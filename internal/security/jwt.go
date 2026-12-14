package security

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

type Claims struct {
	Sub string `json:"sub"`
	Iat int64  `json:"iat"`
	Exp int64  `json:"exp"`
}

type header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

var b64 = base64.RawURLEncoding

// SignToken: HS256 JWT жасайды.
func SignToken(secret []byte, sub string, ttl time.Duration, now time.Time) (string, error) {
	h, _ := json.Marshal(header{Alg: "HS256", Typ: "JWT"})
	c, err := json.Marshal(Claims{Sub: sub, Iat: now.Unix(), Exp: now.Add(ttl).Unix()})
	if err != nil {
		return "", err
	}
	signing := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
	return signing + "." + b64.EncodeToString(sign(secret, signing)), nil
}

// ParseToken: қолтаңбаны, алгоритмді және мерзімді тексереді.
// alg=none және басқа алгоритмдер қабылданбайды.
func ParseToken(secret []byte, token string, now time.Time) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errBadToken
	}

	rawHeader, err := b64.DecodeString(parts[0])
	if err != nil {
		return nil, errBadToken
	}
	var h header
	if err := json.Unmarshal(rawHeader, &h); err != nil || h.Alg != "HS256" {
		return nil, errBadToken
	}

	sig, err := b64.DecodeString(parts[2])
	if err != nil {
		return nil, errBadToken
	}
	if !hmac.Equal(sig, sign(secret, parts[0]+"."+parts[1])) {
		return nil, errBadToken
	}

	rawClaims, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, errBadToken
	}
	var c Claims
	if err := json.Unmarshal(rawClaims, &c); err != nil || c.Sub == "" {
		return nil, errBadToken
	}
	if now.Unix() >= c.Exp {
		return nil, errors.New("token expired")
	}
	return &c, nil
}

func sign(secret []byte, data string) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(data))
	return m.Sum(nil)
}
