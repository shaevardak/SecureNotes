package server

import (
	"context"
	"net"
	"net/http"
	"strings"
	"time"

	"securenotes/internal/security"
)

type ctxKey string

const userIDKey ctxKey = "userID"

// securityHeaders: браузерге қауіпсіздік тақырыптарын жібереді.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		next.ServeHTTP(w, r)
	})
}

// recoverer: panic болса сервер құламайды, клиентке ішкі мәлімет шықпайды.
func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.log.Printf("panic: %v", rec)
				writeError(w, http.StatusInternalServerError, "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// logging: тек метод, жол, статус және уақыт. Тақырыптар мен дене (токен, пароль) журналға жазылмайды.
func (s *Server) logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		s.log.Printf("%s %s -> %d (%s)", r.Method, r.URL.Path, rec.status, time.Since(start).Round(time.Millisecond))
	})
}

// requireAuth: Authorization: Bearer <jwt> жоқ немесе жарамсыз болса 401.
func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		const prefix = "Bearer "
		h := r.Header.Get("Authorization")
		if !strings.HasPrefix(h, prefix) {
			unauthorized(w)
			return
		}
		claims, err := security.ParseToken(s.cfg.JWTSecret, strings.TrimSpace(h[len(prefix):]), s.now())
		if err != nil {
			unauthorized(w)
			return
		}
		// Токен жарамды болса да, пайдаланушы әлі бар екенін тексереміз
		if _, err := s.store.UserByID(claims.Sub); err != nil {
			unauthorized(w)
			return
		}
		ctx := context.WithValue(r.Context(), userIDKey, claims.Sub)
		next(w, r.WithContext(ctx))
	}
}

// ipLimit: auth эндпоинттеріне IP бойынша жиілік шегі.
// X-Forwarded-For-ға сенбейміз: оны клиент өзі жалған жаза алады.
func (s *Server) ipLimit(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.ipLimiter.Allow(clientIP(r)) {
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusTooManyRequests, "too many requests")
			return
		}
		next(w, r)
	}
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="securenotes"`)
	writeError(w, http.StatusUnauthorized, "authentication required")
}

func userID(r *http.Request) string {
	id, _ := r.Context().Value(userIDKey).(string)
	return id
}
