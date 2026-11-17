package token

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func newTestHasher(t *testing.T, fill byte) *Hasher {
	t.Helper()
	h, err := New(bytes.Repeat([]byte{fill}, MinPepperLen))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return h
}

func TestGenerate(t *testing.T) {
	h := newTestHasher(t, 1)

	raw, hash, err := h.GenerateToken()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if len(raw) != 43 {
		t.Fatalf("raw length = %d, want 43", len(raw))
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || len(decoded) != Size {
		t.Fatalf("raw is not %d bytes of base64url: %v", Size, err)
	}
	if len(hash) != sha256.Size {
		t.Fatalf("hash length = %d, want %d", len(hash), sha256.Size)
	}

	again, err := h.Hash(raw)
	if err != nil || !Equal(hash, again) {
		t.Fatalf("Hash(raw) does not match Generate hash: %v", err)
	}
}

func TestGenerateIsUnique(t *testing.T) {
	h := newTestHasher(t, 1)
	seen := make(map[string]struct{})
	for range 1000 {
		raw, _, _ := h.GenerateToken()
		if _, dup := seen[raw]; dup {
			t.Fatal("duplicate token generated")
		}
		seen[raw] = struct{}{}
	}
}

func TestHashDependsOnPepper(t *testing.T) {
	raw, _, _ := newTestHasher(t, 1).GenerateToken()

	a, _ := newTestHasher(t, 1).Hash(raw)
	b, _ := newTestHasher(t, 2).Hash(raw)
	if Equal(a, b) {
		t.Fatal("same hash for different peppers")
	}

	plain := sha256.Sum256([]byte(raw))
	if Equal(a, plain[:]) {
		t.Fatal("hash equals unpeppered SHA-256")
	}
}

func TestHashRejectsMalformed(t *testing.T) {
	h := newTestHasher(t, 1)
	valid, _, _ := h.GenerateToken()

	tests := map[string]string{
		"empty":       "",
		"too short":   valid[:42],
		"too long":    valid + "A",
		"bad chars":   strings.Repeat("!", 43),
		"std base64":  strings.Repeat("+", 43),
		"padded":      valid[:41] + "==",
		"non-canonic": valid[:42] + "B", // last char has unused bits set
	}
	for name, raw := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := h.Hash(raw); !errors.Is(err, ErrMalformed) {
				t.Fatalf("Hash(%q) err = %v, want ErrMalformed", raw, err)
			}
		})
	}
}

func TestNewRejectsWeakPepper(t *testing.T) {
	if _, err := New(make([]byte, MinPepperLen-1)); !errors.Is(err, ErrWeakPepper) {
		t.Fatalf("New err = %v, want ErrWeakPepper", err)
	}
}

func TestNewCopiesPepper(t *testing.T) {
	pepper := bytes.Repeat([]byte{1}, MinPepperLen)
	h, _ := New(pepper)
	raw, before, _ := h.GenerateToken()

	pepper[0] = 9
	after, _ := h.Hash(raw)
	if !Equal(before, after) {
		t.Fatal("mutating the caller's pepper changed the Hasher")
	}
}

func TestPepperFromBase64(t *testing.T) {
	good := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	if p, err := PepperFromBase64(good + "\n"); err != nil || len(p) != 32 {
		t.Fatalf("PepperFromBase64(good) = (%d bytes, %v)", len(p), err)
	}

	short := base64.StdEncoding.EncodeToString(make([]byte, 16))
	for _, in := range []string{"", "not base64!", short} {
		if _, err := PepperFromBase64(in); !errors.Is(err, ErrWeakPepper) {
			t.Fatalf("PepperFromBase64(%q) err = %v, want ErrWeakPepper", in, err)
		}
	}
}
