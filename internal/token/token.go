package token

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
)

const Size = 32

const MinPepperLen = 32

var (
	ErrMalformed  = errors.New("token: malformed token")
	ErrWeakPepper = errors.New("token: pepper must be at least 32 bytes")
)

var encoding = base64.RawURLEncoding.Strict()

var encodedLen = encoding.EncodedLen(Size)

type Hasher struct {
	pepper []byte
}

func New(pepper []byte) (*Hasher, error) {
	if len(pepper) < MinPepperLen {
		return nil, ErrWeakPepper
	}
	return &Hasher{pepper: append([]byte(nil), pepper...)}, nil
}

func PepperFromBase64(s string) ([]byte, error) {
	pepper, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, ErrWeakPepper
	}
	if len(pepper) < MinPepperLen {
		return nil, ErrWeakPepper
	}
	return pepper, nil
}

func (h *Hasher) GenerateToken() (raw string, hash []byte, err error) {
	b := make([]byte, Size)
	rand.Read(b)

	raw = encoding.EncodeToString(b)
	return raw, h.sum(raw), nil
}

func (h *Hasher) Hash(raw string) ([]byte, error) {
	if len(raw) != encodedLen {
		return nil, ErrMalformed
	}
	if _, err := encoding.DecodeString(raw); err != nil {
		return nil, ErrMalformed
	}
	return h.sum(raw), nil
}

// HashKey derives a lookup key from parts, which must not contain NUL bytes.
func (h *Hasher) HashKey(parts ...string) []byte {
	return h.sum(strings.Join(parts, "\x00"))
}

func (h *Hasher) sum(raw string) []byte {
	mac := hmac.New(sha256.New, h.pepper)
	mac.Write([]byte(raw))
	return mac.Sum(nil)
}

func Equal(a, b []byte) bool {
	return hmac.Equal(a, b)
}
