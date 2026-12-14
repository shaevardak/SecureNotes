package security

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func init() { Iterations = 1000 }

func TestPBKDF2Vectors(t *testing.T) {
	// Анықтамалық мәндер Python hashlib.pbkdf2_hmac арқылы алынған
	got := hex.EncodeToString(pbkdf2(sha256.New, []byte("passwd"), []byte("salt"), 1, 64))
	want := "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
	if got != want {
		t.Fatalf("vector 1: %s", got)
	}
	got = hex.EncodeToString(pbkdf2(sha256.New, []byte("Password"), []byte("NaCl"), 80, 64))
	want = "5cd8c5198ca4ce355157529d232cfb4ef412a62851caf68baa9d3b6275a08f30732f01da58401ca08cd817b6a51f46d4dbb508dfbf390308636a887c0412bf6b"
	if got != want {
		t.Fatalf("vector 2: %s", got)
	}
}

func TestPasswordHash(t *testing.T) {
	h1, _ := HashPassword("Secret12345")
	h2, _ := HashPassword("Secret12345")
	if h1 == h2 {
		t.Error("salt кездейсоқ болуы керек: бірдей парольдің хэштері әртүрлі")
	}
	if strings.Contains(h1, "Secret12345") {
		t.Error("хэште ашық пароль болмауы керек")
	}
	if !VerifyPassword("Secret12345", h1) {
		t.Error("дұрыс пароль өтуі керек")
	}
	if VerifyPassword("secret12345", h1) || VerifyPassword("", h1) {
		t.Error("қате пароль өтпеуі керек")
	}
	for _, bad := range []string{"", "x", "pbkdf2-sha256$abc$AA$AA", "pbkdf2-sha256$99999999999$AA$AA", "md5$1$AA$AA"} {
		if VerifyPassword("x", bad) {
			t.Errorf("жарамсыз хэш қабылданды: %q", bad)
		}
	}
}

var secret = []byte("0123456789abcdef0123456789abcdef")

func TestJWT(t *testing.T) {
	now := time.Now()
	tok, _ := SignToken(secret, "user-1", time.Minute, now)

	c, err := ParseToken(secret, tok, now)
	if err != nil || c.Sub != "user-1" {
		t.Fatalf("дұрыс токен: %v %v", c, err)
	}
	if _, err := ParseToken(secret, tok, now.Add(2*time.Minute)); err == nil {
		t.Error("мерзімі өткен токен өтпеуі керек")
	}
	if _, err := ParseToken([]byte("another-secret-another-secret-12"), tok, now); err == nil {
		t.Error("басқа кілтпен қол қойылған токен өтпеуі керек")
	}

	// Payload-ты өзгерту: sub-ты ауыстыру
	parts := strings.Split(tok, ".")
	forged, _ := json.Marshal(Claims{Sub: "admin", Iat: now.Unix(), Exp: now.Add(time.Hour).Unix()})
	parts[1] = base64.RawURLEncoding.EncodeToString(forged)
	if _, err := ParseToken(secret, strings.Join(parts, "."), now); err == nil {
		t.Error("өзгертілген payload өтпеуі керек")
	}

	// alg=none шабуылы
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	none := hdr + "." + parts[1] + "."
	if _, err := ParseToken(secret, none, now); err == nil {
		t.Error("alg=none өтпеуі керек")
	}

	for _, junk := range []string{"", "a.b", "a.b.c", "...."} {
		if _, err := ParseToken(secret, junk, now); err == nil {
			t.Errorf("қоқыс токен өтті: %q", junk)
		}
	}
}

func TestAESGCM(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	aad := []byte("owner:note")
	msg := []byte("құпия мәтін / secret text")

	c1, err := Encrypt(key, msg, aad)
	if err != nil {
		t.Fatal(err)
	}
	c2, _ := Encrypt(key, msg, aad)
	if c1 == c2 {
		t.Error("nonce әр жолы жаңа болуы керек")
	}
	plain, err := Decrypt(key, c1, aad)
	if err != nil || string(plain) != string(msg) {
		t.Fatalf("дешифрлау: %q %v", plain, err)
	}
	if _, err := Decrypt(key, c1, []byte("other:note")); err == nil {
		t.Error("басқа aad-пен дешифрленбеуі керек")
	}
	if _, err := Decrypt([]byte("fedcba9876543210fedcba9876543210"), c1, aad); err == nil {
		t.Error("басқа кілтпен дешифрленбеуі керек")
	}
	raw, _ := base64.StdEncoding.DecodeString(c1)
	raw[len(raw)-1] ^= 1 // шифрмәтінді бұзу
	if _, err := Decrypt(key, base64.StdEncoding.EncodeToString(raw), aad); err == nil {
		t.Error("бұзылған шифрмәтін анықталуы керек")
	}
	if _, err := Encrypt([]byte("short"), msg, aad); err == nil {
		t.Error("қысқа кілт қабылданбауы керек")
	}
}
