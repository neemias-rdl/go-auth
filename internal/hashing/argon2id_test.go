package hashing

import (
	"errors"
	"strings"
	"testing"
)

var testParams = Params{Memory: minMemory, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32}

func newTestHasher(t *testing.T, p Params) *Hasher {
	t.Helper()
	h, err := New(p)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return h
}

func TestHashVerify(t *testing.T) {
	h := newTestHasher(t, testParams)

	enc, err := h.Hash("correct horse")
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if !strings.HasPrefix(enc, "$argon2id$v=19$m=8192,t=1,p=1$") {
		t.Fatalf("unexpected encoding: %s", enc)
	}

	ok, rehash, err := h.Verify("correct horse", enc)
	if err != nil || !ok || rehash {
		t.Fatalf("Verify correct = (%v, %v, %v), want (true, false, nil)", ok, rehash, err)
	}

	ok, _, err = h.Verify("wrong horse", enc)
	if err != nil || ok {
		t.Fatalf("Verify wrong = (%v, %v), want (false, nil)", ok, err)
	}
}

func TestHashUsesRandomSalt(t *testing.T) {
	h := newTestHasher(t, testParams)
	a, _ := h.Hash("same")
	b, _ := h.Hash("same")
	if a == b {
		t.Fatal("two hashes of the same password are identical")
	}
}

func TestNeedsRehash(t *testing.T) {
	old := newTestHasher(t, testParams)
	enc, _ := old.Hash("pw")

	stronger := testParams
	stronger.Iterations = 2
	cur := newTestHasher(t, stronger)

	ok, rehash, err := cur.Verify("pw", enc)
	if err != nil || !ok || !rehash {
		t.Fatalf("Verify = (%v, %v, %v), want (true, true, nil)", ok, rehash, err)
	}
}

func TestPasswordTooLong(t *testing.T) {
	h := newTestHasher(t, testParams)
	long := strings.Repeat("a", MaxPasswordLen+1)

	if _, err := h.Hash(long); !errors.Is(err, ErrPasswordTooLong) {
		t.Fatalf("Hash err = %v, want ErrPasswordTooLong", err)
	}
	if _, _, err := h.Verify(long, "$argon2id$..."); !errors.Is(err, ErrPasswordTooLong) {
		t.Fatalf("Verify err = %v, want ErrPasswordTooLong", err)
	}
}

func TestVerifyRejectsBadHashes(t *testing.T) {
	h := newTestHasher(t, testParams)
	salt := "c29tZXNhbHRzb21lc2FsdA"                       // 16 bytes
	key := "a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2U" // 32 bytes

	tests := []struct {
		name    string
		encoded string
		want    error
	}{
		{"empty", "", ErrInvalidHash},
		{"wrong algorithm", "$argon2i$v=19$m=8192,t=1,p=1$" + salt + "$" + key, ErrInvalidHash},
		{"wrong version", "$argon2id$v=16$m=8192,t=1,p=1$" + salt + "$" + key, ErrIncompatibleVersion},
		{"too few parts", "$argon2id$v=19$m=8192,t=1,p=1$" + salt, ErrInvalidHash},
		{"bad params", "$argon2id$v=19$m=x,t=1,p=1$" + salt + "$" + key, ErrInvalidHash},
		{"trailing params", "$argon2id$v=19$m=8192,t=1,p=1,x=1$" + salt + "$" + key, ErrInvalidHash},
		{"huge memory", "$argon2id$v=19$m=4194304,t=1,p=1$" + salt + "$" + key, ErrInvalidHash},
		{"zero iterations", "$argon2id$v=19$m=8192,t=0,p=1$" + salt + "$" + key, ErrInvalidHash},
		{"bad salt", "$argon2id$v=19$m=8192,t=1,p=1$!!!$" + key, ErrInvalidHash},
		{"short key", "$argon2id$v=19$m=8192,t=1,p=1$" + salt + "$a2V5", ErrInvalidHash},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ok, _, err := h.Verify("pw", tc.encoded)
			if ok || !errors.Is(err, tc.want) {
				t.Fatalf("Verify = (%v, %v), want (false, %v)", ok, err, tc.want)
			}
		})
	}
}

func TestNewRejectsInvalidParams(t *testing.T) {
	bad := testParams
	bad.Parallelism = 0
	if _, err := New(bad); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("New err = %v, want ErrInvalidParams", err)
	}
	if _, err := New(DefaultParams); err != nil {
		t.Fatalf("New(DefaultParams): %v", err)
	}
}
