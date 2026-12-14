package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"securenotes/internal/config"
	"securenotes/internal/security"
	"securenotes/internal/store"
)

func init() { security.Iterations = 1000 }

var testCfg = &config.Config{
	JWTSecret: []byte("0123456789abcdef0123456789abcdef"),
	EncKey:    []byte("fedcba9876543210fedcba9876543210"),
	TokenTTL:  15 * time.Minute,
}

type env struct {
	h  http.Handler
	st *store.Store
}

func newEnv() *env {
	st := store.New()
	return &env{h: New(testCfg, st, log.New(io.Discard, "", 0)), st: st}
}

func (e *env) do(method, path, token string, body any) *httptest.ResponseRecorder {
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		raw, _ := json.Marshal(b)
		rd = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, rd)
	req.RemoteAddr = "192.0.2.10:5555"
	if rd != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("JSON оқу: %v (%s)", err, rec.Body.String())
	}
	return v
}

// registerAndLogin: пайдаланушыны тіркеп, токен мен id қайтарады.
func (e *env) registerAndLogin(t *testing.T, email, pass string) (token, id string) {
	t.Helper()
	rec := e.do("POST", "/register", "", map[string]string{"email": email, "password": pass})
	if rec.Code != 201 {
		t.Fatalf("register: %d %s", rec.Code, rec.Body)
	}
	id = decode[map[string]string](t, rec)["id"]
	rec = e.do("POST", "/login", "", map[string]string{"email": email, "password": pass})
	if rec.Code != 200 {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}
	return decode[map[string]any](t, rec)["token"].(string), id
}

func TestRegisterValidation(t *testing.T) {
	e := newEnv()
	cases := []struct {
		name string
		body any
		code int
	}{
		{"бос өрістер", map[string]string{"email": "", "password": ""}, 400},
		{"қате email", map[string]string{"email": "abc@", "password": "Strong12345"}, 400},
		{"қысқа пароль", map[string]string{"email": "a@b.kz", "password": "abc123"}, 400},
		{"тек әріптен пароль", map[string]string{"email": "a@b.kz", "password": "abcdefghijkl"}, 400},
		{"белгісіз өріс", `{"email":"a@b.kz","password":"Strong12345","role":"admin"}`, 400},
		{"бұзылған JSON", `{"email":`, 400},
		{"артық JSON", `{"email":"a@b.kz","password":"Strong12345"}{}`, 400},
		{"дұрыс", map[string]string{"email": "a@b.kz", "password": "Strong12345"}, 201},
		{"қайталанған email", map[string]string{"email": "A@B.kz", "password": "Strong12345"}, 409},
	}
	for _, c := range cases {
		if rec := e.do("POST", "/register", "", c.body); rec.Code != c.code {
			t.Errorf("%s: күтілген %d, келгені %d (%s)", c.name, c.code, rec.Code, rec.Body)
		}
	}
}

func TestRegisterResponseHidesPassword(t *testing.T) {
	e := newEnv()
	rec := e.do("POST", "/register", "", map[string]string{"email": "a@b.kz", "password": "Strong12345"})
	if strings.Contains(rec.Body.String(), "Strong12345") || strings.Contains(rec.Body.String(), "pbkdf2") {
		t.Error("жауапта пароль немесе хэш болмауы керек")
	}
	u, _ := e.st.UserByEmail("a@b.kz")
	if u.PasswordHash == "Strong12345" || !strings.HasPrefix(u.PasswordHash, "pbkdf2-sha256$") {
		t.Error("қоймада пароль хэштелген болуы керек")
	}
}

func TestLogin(t *testing.T) {
	e := newEnv()
	e.registerAndLogin(t, "a@b.kz", "Strong12345")

	wrongPass := e.do("POST", "/login", "", map[string]string{"email": "a@b.kz", "password": "Wrong12345"})
	noUser := e.do("POST", "/login", "", map[string]string{"email": "nobody@b.kz", "password": "Wrong12345"})
	if wrongPass.Code != 401 || noUser.Code != 401 {
		t.Fatalf("қате деректер 401 беруі керек: %d, %d", wrongPass.Code, noUser.Code)
	}
	if wrongPass.Body.String() != noUser.Body.String() {
		t.Error("қате пароль мен жоқ email бірдей жауап беруі керек (user enumeration)")
	}
	if rec := e.do("POST", "/login", "", map[string]string{"email": "", "password": ""}); rec.Code != 400 {
		t.Errorf("бос өрістер: %d", rec.Code)
	}
}

func TestLoginLockout(t *testing.T) {
	e := newEnv()
	e.registerAndLogin(t, "a@b.kz", "Strong12345")
	for i := 0; i < 5; i++ {
		if rec := e.do("POST", "/login", "", map[string]string{"email": "a@b.kz", "password": "Wrong12345"}); rec.Code != 401 {
			t.Fatalf("әрекет %d: %d", i+1, rec.Code)
		}
	}
	// Енді дұрыс пароль да өтпейді: аккаунт уақытша бұғатталған
	rec := e.do("POST", "/login", "", map[string]string{"email": "a@b.kz", "password": "Strong12345"})
	if rec.Code != 429 {
		t.Errorf("5 сәтсіздіктен кейін 429 күтілді, келгені %d", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("Retry-After тақырыбы жоқ")
	}
}

func TestIPRateLimit(t *testing.T) {
	e := newEnv()
	var last int
	for i := 0; i < 31; i++ {
		last = e.do("POST", "/login", "", map[string]string{"email": "x@y.kz", "password": "z"}).Code
	}
	if last != 429 {
		t.Errorf("31-ші сұраныс 429 болуы керек, келгені %d", last)
	}
}

func TestProtectedRoutesNeedAuth(t *testing.T) {
	e := newEnv()
	token, id := e.registerAndLogin(t, "a@b.kz", "Strong12345")

	routes := [][2]string{{"GET", "/me"}, {"GET", "/notes"}, {"POST", "/notes"}, {"GET", "/notes/abc"}, {"DELETE", "/notes/abc"}}
	for _, r := range routes {
		if rec := e.do(r[0], r[1], "", nil); rec.Code != 401 {
			t.Errorf("%s %s токенсіз: %d", r[0], r[1], rec.Code)
		}
		if rec := e.do(r[0], r[1], "garbage.token.here", nil); rec.Code != 401 {
			t.Errorf("%s %s жарамсыз токен: %d", r[0], r[1], rec.Code)
		}
	}

	if rec := e.do("GET", "/me", token, nil); rec.Code != 200 || decode[map[string]string](t, rec)["id"] != id {
		t.Errorf("/me дұрыс токенмен: %d", rec.Code)
	}

	// Өзгертілген қолтаңба
	if rec := e.do("GET", "/me", token[:len(token)-2]+"xx", nil); rec.Code != 401 {
		t.Errorf("бұзылған қолтаңба: %d", rec.Code)
	}
	// Мерзімі өткен токен
	expired, _ := security.SignToken(testCfg.JWTSecret, id, time.Minute, time.Now().Add(-time.Hour))
	if rec := e.do("GET", "/me", expired, nil); rec.Code != 401 {
		t.Errorf("мерзімі өткен токен: %d", rec.Code)
	}
	// alg=none
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	pl := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"` + id + `","exp":99999999999}`))
	if rec := e.do("GET", "/me", hdr+"."+pl+".", nil); rec.Code != 401 {
		t.Errorf("alg=none: %d", rec.Code)
	}
	// Жоқ пайдаланушыға берілген дұрыс қол қойылған токен
	ghost, _ := security.SignToken(testCfg.JWTSecret, "ghost", time.Minute, time.Now())
	if rec := e.do("GET", "/me", ghost, nil); rec.Code != 401 {
		t.Errorf("жоқ пайдаланушы: %d", rec.Code)
	}
}

func TestNotesCRUDAndValidation(t *testing.T) {
	e := newEnv()
	token, _ := e.registerAndLogin(t, "a@b.kz", "Strong12345")

	if rec := e.do("POST", "/notes", token, map[string]string{"title": "", "body": "x"}); rec.Code != 400 {
		t.Errorf("бос тақырып: %d", rec.Code)
	}
	if rec := e.do("POST", "/notes", token, map[string]string{"title": "t", "body": strings.Repeat("x", 5001)}); rec.Code != 400 {
		t.Errorf("ұзын мәтін: %d", rec.Code)
	}

	rec := e.do("POST", "/notes", token, map[string]string{"title": "Тақырып", "body": "Мәтін"})
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	nid := decode[noteView](t, rec).ID

	if rec := e.do("GET", "/notes/"+nid, token, nil); rec.Code != 200 || decode[noteView](t, rec).Body != "Мәтін" {
		t.Errorf("get: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do("GET", "/notes", token, nil); rec.Code != 200 || len(decode[[]noteView](t, rec)) != 1 {
		t.Errorf("list: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do("DELETE", "/notes/"+nid, token, nil); rec.Code != 204 {
		t.Errorf("delete: %d", rec.Code)
	}
	if rec := e.do("GET", "/notes/"+nid, token, nil); rec.Code != 404 {
		t.Errorf("жойылғаннан кейін: %d", rec.Code)
	}
}

func TestNotesIsolationBetweenUsers(t *testing.T) {
	e := newEnv()
	alice, _ := e.registerAndLogin(t, "alice@b.kz", "Strong12345")
	bob, _ := e.registerAndLogin(t, "bob@b.kz", "Strong12345")

	rec := e.do("POST", "/notes", alice, map[string]string{"title": "A", "body": "alice secret"})
	nid := decode[noteView](t, rec).ID

	if rec := e.do("GET", "/notes/"+nid, bob, nil); rec.Code != 404 {
		t.Errorf("Bob Alice жазбасын оқи алмауы керек: %d", rec.Code)
	}
	if rec := e.do("DELETE", "/notes/"+nid, bob, nil); rec.Code != 404 {
		t.Errorf("Bob Alice жазбасын жоя алмауы керек: %d", rec.Code)
	}
	if rec := e.do("GET", "/notes", bob, nil); strings.Contains(rec.Body.String(), "alice secret") {
		t.Error("Bob тізімінде Alice деректері болмауы керек")
	}
	if rec := e.do("GET", "/notes/"+nid, alice, nil); rec.Code != 200 {
		t.Errorf("Alice өз жазбасын көруі керек: %d", rec.Code)
	}
}

func TestNotesEncryptedAtRest(t *testing.T) {
	e := newEnv()
	token, id := e.registerAndLogin(t, "a@b.kz", "Strong12345")
	e.do("POST", "/notes", token, map[string]string{"title": "UNIQUE-TITLE-77", "body": "UNIQUE-BODY-88"})

	raw := e.st.NotesByOwner(id)
	if len(raw) != 1 {
		t.Fatal("жазба қоймада жоқ")
	}
	if strings.Contains(raw[0].Blob, "UNIQUE") {
		t.Error("қоймада мәтін ашық күйде жатыр")
	}

	// Шифрланған блокты басқа жазбаға көшіру: aad сәйкес келмейді
	other := *raw[0]
	other.ID = store.NewID()
	e.st.AddNote(&other)
	if rec := e.do("GET", "/notes/"+other.ID, token, nil); rec.Code != 500 {
		t.Errorf("көшірілген блок дешифрленбеуі керек, келгені %d", rec.Code)
	}
}

func TestBodyTooLargeAndContentType(t *testing.T) {
	e := newEnv()
	big := `{"email":"a@b.kz","password":"` + strings.Repeat("A", 70_000) + `"}`
	if rec := e.do("POST", "/register", "", big); rec.Code != 413 {
		t.Errorf("үлкен дене: %d", rec.Code)
	}

	req := httptest.NewRequest("POST", "/register", strings.NewReader(`{"email":"a@b.kz","password":"Strong12345"}`))
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != 415 {
		t.Errorf("Content-Type: %d", rec.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	e := newEnv()
	rec := e.do("GET", "/health", "", nil)
	for _, h := range []string{"X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy", "Referrer-Policy", "Cache-Control", "Strict-Transport-Security"} {
		if rec.Header().Get(h) == "" {
			t.Errorf("%s тақырыбы жоқ", h)
		}
	}
	// Қате жауаптарда да тақырыптар бар
	if rec := e.do("GET", "/me", "", nil); rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("401 жауапта тақырыптар жоқ")
	}
}

func TestMethodNotAllowed(t *testing.T) {
	e := newEnv()
	if rec := e.do("GET", "/login", "", nil); rec.Code != 405 {
		t.Errorf("GET /login: %d", rec.Code)
	}
}
