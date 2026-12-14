package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setEnv(t *testing.T, kv map[string]string) {
	t.Helper()
	for _, k := range []string{"ADDR", "TOKEN_TTL_MIN", "JWT_SECRET", "ENC_KEY"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	for k, v := range kv {
		t.Setenv(k, v)
	}
}

const goodKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=" // 32 байт

func TestLoad(t *testing.T) {
	setEnv(t, nil)
	if _, err := Load(); err == nil {
		t.Error("құпиясыз іске қосылмауы керек")
	}
	setEnv(t, map[string]string{"JWT_SECRET": "short", "ENC_KEY": goodKey})
	if _, err := Load(); err == nil {
		t.Error("қысқа JWT_SECRET қабылданбауы керек")
	}
	setEnv(t, map[string]string{"JWT_SECRET": strings.Repeat("s", 32), "ENC_KEY": "bm90LTMyLWJ5dGVz"})
	if _, err := Load(); err == nil {
		t.Error("қате ұзындықтағы ENC_KEY қабылданбауы керек")
	}
	setEnv(t, map[string]string{"JWT_SECRET": strings.Repeat("s", 32), "ENC_KEY": goodKey})
	cfg, err := Load()
	if err != nil || len(cfg.EncKey) != 32 {
		t.Fatalf("дұрыс баптау: %v", err)
	}
}

func TestDotEnvDoesNotOverrideEnv(t *testing.T) {
	setEnv(t, map[string]string{"ADDR": ":9999"})
	p := filepath.Join(t.TempDir(), ".env")
	os.WriteFile(p, []byte("# comment\nADDR=:1111\nJWT_SECRET=\"abc\"\n"), 0o600)
	if err := LoadDotEnv(p); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("ADDR") != ":9999" {
		t.Error("ортa айнымалысы .env-пен қайта жазылмауы керек")
	}
	if os.Getenv("JWT_SECRET") != "abc" {
		t.Error(".env мәні оқылмады")
	}
	if err := LoadDotEnv(filepath.Join(t.TempDir(), "missing")); err != nil {
		t.Error("жоқ .env қате болмауы керек")
	}
}
