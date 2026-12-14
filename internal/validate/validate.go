// Package validate пайдаланушы енгізген деректерді сервер жағында тексереді.
// Клиенттегі тексеру қауіпсіздік емес, тек ыңғайлылық: сервер оған сенбейді.
package validate

import (
	"errors"
	"net/mail"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	MinPasswordLen = 10
	MaxPasswordLen = 128
	MaxEmailLen    = 254
	MaxTitleLen    = 100
	MaxBodyLen     = 5000
)

var commonPasswords = map[string]bool{
	"password123": true, "1234567890": true, "qwerty12345": true,
	"password1234": true, "admin12345": true, "iloveyou123": true,
	"qwertyuiop1": true, "1q2w3e4r5t": true,
}

// Email: бос емес, пішімі дұрыс, "Name <a@b.c>" түріне жол берілмейді. Нормаланған мәнді қайтарады.
func Email(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "", errors.New("email is required")
	}
	if len(s) > MaxEmailLen {
		return "", errors.New("email is too long")
	}
	addr, err := mail.ParseAddress(s)
	if err != nil || addr.Address != s {
		return "", errors.New("email format is invalid")
	}
	at := strings.LastIndexByte(s, '@')
	if !strings.Contains(s[at+1:], ".") {
		return "", errors.New("email format is invalid")
	}
	return s, nil
}

// Password: ұзындығы, әріп + сан, кең тараған парольдер емес.
func Password(s string) error {
	n := utf8.RuneCountInString(s)
	if n < MinPasswordLen {
		return errors.New("password must be at least 10 characters")
	}
	if n > MaxPasswordLen {
		return errors.New("password is too long")
	}
	var letter, digit bool
	for _, r := range s {
		if unicode.IsLetter(r) {
			letter = true
		}
		if unicode.IsDigit(r) {
			digit = true
		}
	}
	if !letter || !digit {
		return errors.New("password must contain letters and digits")
	}
	if commonPasswords[strings.ToLower(s)] {
		return errors.New("password is too common")
	}
	return nil
}

func NoteTitle(s string) (string, error) {
	s = strings.TrimSpace(s)
	n := utf8.RuneCountInString(s)
	if n == 0 {
		return "", errors.New("title is required")
	}
	if n > MaxTitleLen {
		return "", errors.New("title is too long")
	}
	if hasControl(s, false) {
		return "", errors.New("title contains invalid characters")
	}
	return s, nil
}

func NoteBody(s string) (string, error) {
	s = strings.TrimSpace(s)
	n := utf8.RuneCountInString(s)
	if n == 0 {
		return "", errors.New("body is required")
	}
	if n > MaxBodyLen {
		return "", errors.New("body is too long")
	}
	if hasControl(s, true) {
		return "", errors.New("body contains invalid characters")
	}
	return s, nil
}

func hasControl(s string, allowWhitespace bool) bool {
	for _, r := range s {
		if allowWhitespace && (r == '\n' || r == '\r' || r == '\t') {
			continue
		}
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}
