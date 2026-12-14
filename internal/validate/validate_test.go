package validate

import (
	"strings"
	"testing"
)

func TestEmail(t *testing.T) {
	ok, err := Email("  User@Mail.KZ ")
	if err != nil || ok != "user@mail.kz" {
		t.Fatalf("got %q, %v", ok, err)
	}
	bad := []string{"", "abc", "abc@", "@mail.kz", "a@b", "Name <a@b.kz>", "a b@c.kz", strings.Repeat("a", 250) + "@b.kz"}
	for _, e := range bad {
		if _, err := Email(e); err == nil {
			t.Errorf("email %q қабылданбауы керек еді", e)
		}
	}
}

func TestPassword(t *testing.T) {
	good := []string{"Abcdefgh12", "парольтест123"}
	for _, p := range good {
		if err := Password(p); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
	bad := []string{"", "short1", "onlyletterslong", "1234567890", "password123", "Password123", strings.Repeat("a1", 70)}
	// "Password123" жалпы тізімде (кіші әріппен) бар
	for _, p := range bad {
		if err := Password(p); err == nil {
			t.Errorf("пароль %q қабылданбауы керек еді", p)
		}
	}
}

func TestNote(t *testing.T) {
	if _, err := NoteTitle("  "); err == nil {
		t.Error("бос тақырып")
	}
	if _, err := NoteTitle("a\x00b"); err == nil {
		t.Error("басқару таңбасы")
	}
	if _, err := NoteTitle(strings.Repeat("я", 101)); err == nil {
		t.Error("ұзын тақырып")
	}
	if _, err := NoteBody("жол1\nжол2\tтаб"); err != nil {
		t.Errorf("жаңа жол мен таб рұқсат: %v", err)
	}
	if _, err := NoteBody(strings.Repeat("x", 5001)); err == nil {
		t.Error("ұзын мәтін")
	}
}
