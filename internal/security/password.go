// Package security: құпия сөзді хэштеу, JWT және AES-GCM шифрлау.
// Тек стандартты кітапхана қолданылады (сыртқы тәуелділік жоқ).
package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"strconv"
	"strings"
	"sync"
)

// Iterations: PBKDF2-HMAC-SHA256 итерация саны (OWASP ұсынысы ~600k).
// Тесттерде уақытты үнемдеу үшін азайтуға болады.
var Iterations = 600_000

const (
	saltLen       = 16
	keyLen        = 32
	maxIterations = 5_000_000 // жазылған хэштегі итерацияға жоғарғы шек (DoS-тан қорғану)
)

// pbkdf2: RFC 8018 бойынша PBKDF2.
func pbkdf2(h func() hash.Hash, password, salt []byte, iter, length int) []byte {
	prf := hmac.New(h, password)
	hashLen := prf.Size()
	blocks := (length + hashLen - 1) / hashLen

	var buf [4]byte
	dk := make([]byte, 0, blocks*hashLen)
	u := make([]byte, hashLen)

	for block := 1; block <= blocks; block++ {
		prf.Reset()
		prf.Write(salt)
		buf[0] = byte(block >> 24)
		buf[1] = byte(block >> 16)
		buf[2] = byte(block >> 8)
		buf[3] = byte(block)
		prf.Write(buf[:4])
		dk = prf.Sum(dk)
		t := dk[len(dk)-hashLen:]
		copy(u, t)

		for n := 2; n <= iter; n++ {
			prf.Reset()
			prf.Write(u)
			u = u[:0]
			u = prf.Sum(u)
			for x := range u {
				t[x] ^= u[x]
			}
		}
	}
	return dk[:length]
}

// HashPassword: "pbkdf2-sha256$iter$salt$hash" форматындағы жол қайтарады.
// Әр пароль үшін кездейсоқ salt қолданылады.
func HashPassword(password string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk := pbkdf2(sha256.New, []byte(password), salt, Iterations, keyLen)
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s",
		Iterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk)), nil
}

// VerifyPassword: тұрақты уақытта салыстырады (timing attack-тан қорғау).
func VerifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1 || iter > maxIterations {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(want) == 0 {
		return false
	}
	got := pbkdf2(sha256.New, []byte(password), salt, iter, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

var (
	dummyOnce sync.Once
	dummyHash string
)

// DummyVerify: жоқ пайдаланушы үшін де хэштеу уақытын жұмсайды,
// сонда жауап уақытына қарап email бар-жоғын білу мүмкін болмайды.
func DummyVerify(password string) {
	dummyOnce.Do(func() { dummyHash, _ = HashPassword("dummy-password-for-timing") })
	VerifyPassword(password, dummyHash)
}

var errBadToken = errors.New("invalid token")
