// Package server: маршруттар, middleware және HTTP өңдеушілер.
package server

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"time"

	"securenotes/internal/config"
	"securenotes/internal/ratelimit"
	"securenotes/internal/security"
	"securenotes/internal/store"
	"securenotes/internal/validate"
)

type Server struct {
	cfg   *config.Config
	store *store.Store
	log   *log.Logger
	now   func() time.Time

	ipLimiter   *ratelimit.Limiter // IP бойынша /register, /login жиілігі
	failLimiter *ratelimit.Limiter // email бойынша сәтсіз кіру әрекеттері
}

func New(cfg *config.Config, st *store.Store, logger *log.Logger) http.Handler {
	s := &Server{
		cfg:         cfg,
		store:       st,
		log:         logger,
		now:         time.Now,
		ipLimiter:   ratelimit.New(30, time.Minute),
		failLimiter: ratelimit.New(5, 15*time.Minute),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("POST /register", s.ipLimit(s.register))
	mux.HandleFunc("POST /login", s.ipLimit(s.login))
	mux.HandleFunc("GET /me", s.requireAuth(s.me))
	mux.HandleFunc("POST /notes", s.requireAuth(s.createNote))
	mux.HandleFunc("GET /notes", s.requireAuth(s.listNotes))
	mux.HandleFunc("GET /notes/{id}", s.requireAuth(s.getNote))
	mux.HandleFunc("DELETE /notes/{id}", s.requireAuth(s.deleteNote))

	return s.logging(s.recoverer(securityHeaders(mux)))
}

type credentials struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	var in credentials
	if !decodeJSON(w, r, &in) {
		return
	}
	email, err := validate.Email(in.Email)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := validate.Password(in.Password); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	hash, err := security.HashPassword(in.Password)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	u, err := s.store.CreateUser(email, hash)
	if errors.Is(err, store.ErrEmailTaken) {
		writeError(w, http.StatusConflict, "registration could not be completed")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"id": u.ID, "email": u.Email})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in credentials
	if !decodeJSON(w, r, &in) {
		return
	}
	email, err := validate.Email(in.Email)
	if err != nil || in.Password == "" {
		writeError(w, http.StatusBadRequest, "email and password are required")
		return
	}

	// Бұғатталған аккаунтқа пароль тексерместен бас тартамыз
	if s.failLimiter.Blocked(email) {
		w.Header().Set("Retry-After", "900")
		writeError(w, http.StatusTooManyRequests, "too many failed attempts, try again later")
		return
	}

	u, err := s.store.UserByEmail(email)
	if err != nil {
		security.DummyVerify(in.Password) // уақытты теңестіру
		s.failLimiter.Record(email)
		writeError(w, http.StatusUnauthorized, "invalid email or password")
		return
	}
	if !security.VerifyPassword(in.Password, u.PasswordHash) {
		s.failLimiter.Record(email)
		writeError(w, http.StatusUnauthorized, "invalid email or password")
		return
	}

	s.failLimiter.Reset(email)
	token, err := security.SignToken(s.cfg.JWTSecret, u.ID, s.cfg.TokenTTL, s.now())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token":      token,
		"token_type": "Bearer",
		"expires_in": int(s.cfg.TokenTTL.Seconds()),
	})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	u, err := s.store.UserByID(userID(r))
	if err != nil {
		unauthorized(w)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": u.ID, "email": u.Email})
}

// ---- Жазбалар: мазмұны AES-256-GCM-мен шифрланып сақталады ----

type notePayload struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

type noteView struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Body      string    `json:"body"`
	CreatedAt time.Time `json:"created_at"`
}

func aad(ownerID, noteID string) []byte { return []byte(ownerID + ":" + noteID) }

func (s *Server) openNote(n *store.Note) (*noteView, error) {
	plain, err := security.Decrypt(s.cfg.EncKey, n.Blob, aad(n.OwnerID, n.ID))
	if err != nil {
		return nil, err
	}
	var p notePayload
	if err := json.Unmarshal(plain, &p); err != nil {
		return nil, err
	}
	return &noteView{ID: n.ID, Title: p.Title, Body: p.Body, CreatedAt: n.CreatedAt}, nil
}

func (s *Server) createNote(w http.ResponseWriter, r *http.Request) {
	var in notePayload
	if !decodeJSON(w, r, &in) {
		return
	}
	title, err := validate.NoteTitle(in.Title)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	body, err := validate.NoteBody(in.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	owner := userID(r)
	id := store.NewID()
	plain, _ := json.Marshal(notePayload{Title: title, Body: body})
	blob, err := security.Encrypt(s.cfg.EncKey, plain, aad(owner, id))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	n := &store.Note{ID: id, OwnerID: owner, Blob: blob, CreatedAt: s.now().UTC()}
	s.store.AddNote(n)

	writeJSON(w, http.StatusCreated, noteView{ID: id, Title: title, Body: body, CreatedAt: n.CreatedAt})
}

func (s *Server) listNotes(w http.ResponseWriter, r *http.Request) {
	notes := s.store.NotesByOwner(userID(r))
	out := make([]*noteView, 0, len(notes))
	for _, n := range notes {
		v, err := s.openNote(n)
		if err != nil {
			s.log.Printf("decrypt failed for note %s", n.ID)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, out)
}

// Басқа біреудің жазбасы үшін 403 емес 404: жазбаның бар-жоғын да ашпаймыз.
func (s *Server) getNote(w http.ResponseWriter, r *http.Request) {
	n, err := s.store.NoteByOwner(userID(r), r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "note not found")
		return
	}
	v, err := s.openNote(n)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) deleteNote(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteNote(userID(r), r.PathValue("id")); err != nil {
		writeError(w, http.StatusNotFound, "note not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
