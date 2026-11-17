package account

import (
	"errors"
	"strings"
	"testing"

	"go-auth/internal/hashing"
)

func TestNormalizeEmail(t *testing.T) {
	valid := map[string]string{
		"alice@example.com":       "alice@example.com",
		"  Alice@Example.COM \n":  "alice@example.com",
		"a.b+tag@sub.example.org": "a.b+tag@sub.example.org",
	}
	for in, want := range valid {
		got, err := NormalizeEmail(in)
		if err != nil || got != want {
			t.Errorf("NormalizeEmail(%q) = (%q, %v), want %q", in, got, err, want)
		}
	}

	invalid := []string{
		"",
		"   ",
		"not-an-email",
		"@example.com",
		"alice@",
		"Alice <alice@example.com>",
		"<alice@example.com>",
		"alice@example.com, bob@example.com",
		strings.Repeat("a", MaxEmailLen) + "@example.com",
	}
	for _, in := range invalid {
		if _, err := NormalizeEmail(in); !errors.Is(err, ErrInvalidEmail) {
			t.Errorf("NormalizeEmail(%q) err = %v, want ErrInvalidEmail", in, err)
		}
	}
}

func TestValidatePassword(t *testing.T) {
	if err := validatePassword("x"); err != nil {
		t.Fatalf("validatePassword(x) = %v", err)
	}
	for _, in := range []string{"", strings.Repeat("a", hashing.MaxPasswordLen+1)} {
		if err := validatePassword(in); !errors.Is(err, ErrInvalidPassword) {
			t.Errorf("validatePassword(len %d) err = %v, want ErrInvalidPassword", len(in), err)
		}
	}
}
