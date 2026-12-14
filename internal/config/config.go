// Package config құпия баптауларды код ішінде емес, ортa айнымалыларынан (.env) оқиды.
package config

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Addr      string
	JWTSecret []byte
	EncKey    []byte
	TokenTTL  time.Duration
}

// LoadDotEnv .env файлын оқиды. Бар ортa айнымалыларын қайта жазбайды.
func LoadDotEnv(path string) error {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil // .env міндетті емес: айнымалылар ортадан келуі мүмкін
		}
		return err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if _, exists := os.LookupEnv(k); !exists {
			os.Setenv(k, v)
		}
	}
	return sc.Err()
}

// Load баптауларды тексереді. Құпия мәндер жоқ немесе әлсіз болса, қосымша іске қосылмайды.
func Load() (*Config, error) {
	cfg := &Config{Addr: ":8080", TokenTTL: 15 * time.Minute}

	if v := os.Getenv("ADDR"); v != "" {
		cfg.Addr = v
	}
	if v := os.Getenv("TOKEN_TTL_MIN"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 24*60 {
			return nil, errors.New("TOKEN_TTL_MIN 1..1440 аралығындағы бүтін сан болуы керек")
		}
		cfg.TokenTTL = time.Duration(n) * time.Minute
	}

	secret := os.Getenv("JWT_SECRET")
	if len(secret) < 32 {
		return nil, errors.New("JWT_SECRET жоқ немесе 32 таңбадан қысқа (go run ./cmd/genkeys)")
	}
	cfg.JWTSecret = []byte(secret)

	rawKey := os.Getenv("ENC_KEY")
	key, err := base64.StdEncoding.DecodeString(rawKey)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("ENC_KEY base64 форматындағы 32 байт болуы керек (go run ./cmd/genkeys)")
	}
	cfg.EncKey = key

	return cfg, nil
}
