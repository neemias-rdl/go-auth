package account

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"go-auth/internal/hashing"
	"go-auth/internal/session"
	"go-auth/internal/store/storetest"
	"go-auth/internal/token"
)

var testParams = hashing.Params{Memory: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32}

type sentMail struct{ to, subject, body string }

type fakeMailer struct {
	sent []sentMail
	err  error
}

func (m *fakeMailer) Send(_ context.Context, to, subject, body string) error {
	m.sent = append(m.sent, sentMail{to, subject, body})
	return m.err
}

func (m *fakeMailer) lastToken(t *testing.T) string {
	t.Helper()
	if len(m.sent) == 0 {
		t.Fatal("no email sent")
	}
	_, rest, ok := strings.Cut(m.sent[len(m.sent)-1].body, "token=")
	if !ok {
		t.Fatal("no token in email")
	}
	return strings.Fields(rest)[0]
}

type harness struct {
	svc      *Service
	sessions *session.Service
	store    *storetest.Store
	mailer   *fakeMailer
	verify   Verification
	clock    time.Time
}

func newHasher(t *testing.T, p hashing.Params) *hashing.Hasher {
	t.Helper()
	h, err := hashing.New(p)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{store: storetest.New(), mailer: &fakeMailer{}, clock: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	now := func() time.Time { return h.clock }
	h.store.Now = now

	tokens, err := token.New(bytes.Repeat([]byte{1}, token.MinPepperLen))
	if err != nil {
		t.Fatal(err)
	}
	h.verify = Verification{Tokens: tokens, Mailer: h.mailer, BaseURL: &url.URL{Scheme: "https", Host: "auth.example.com"}, TTL: 24 * time.Hour}
	h.svc, err = New(h.store, newHasher(t, testParams), h.verify, now)
	if err != nil {
		t.Fatal(err)
	}
	h.sessions, err = session.New(h.store, tokens, session.DefaultConfig, now)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *harness) registerUnverified(t *testing.T, email, password string) Account {
	t.Helper()
	a, err := h.svc.Register(context.Background(), email, password)
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	return a
}

func (h *harness) register(t *testing.T, email, password string) Account {
	t.Helper()
	a := h.registerUnverified(t, email, password)
	if err := h.svc.VerifyEmail(context.Background(), h.mailer.lastToken(t)); err != nil {
		t.Fatalf("VerifyEmail: %v", err)
	}
	got, err := h.svc.Get(context.Background(), a.ID)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func (h *harness) login(t *testing.T, userID uuid.UUID) string {
	t.Helper()
	tok, _, err := h.sessions.Create(context.Background(), userID)
	if err != nil {
		t.Fatalf("session.Create: %v", err)
	}
	return tok
}

func (h *harness) sessionValid(sessionToken string) bool {
	_, _, err := h.sessions.Authenticate(context.Background(), sessionToken)
	return err == nil
}

func TestRegister(t *testing.T) {
	h := newHarness(t)
	a := h.register(t, "  Alice@Example.com ", "secret")

	if a.Email != "alice@example.com" || !a.Active() || !a.CreatedAt.Equal(h.clock) {
		t.Fatalf("unexpected account: %+v", a)
	}
	stored := h.store.Users[a.ID].HashedPassword
	if !strings.HasPrefix(stored, "$argon2id$") || strings.Contains(stored, "secret") {
		t.Fatalf("password not hashed: %q", stored)
	}
}

func TestRegisterRejectsDuplicateEmail(t *testing.T) {
	h := newHarness(t)
	h.register(t, "alice@example.com", "secret")

	for _, email := range []string{"alice@example.com", "ALICE@example.com", " alice@EXAMPLE.com "} {
		if _, err := h.svc.Register(context.Background(), email, "other"); !errors.Is(err, ErrEmailTaken) {
			t.Errorf("Register(%q) err = %v, want ErrEmailTaken", email, err)
		}
	}
}

func TestRegisterValidatesBeforeWriting(t *testing.T) {
	h := newHarness(t)
	tests := []struct {
		email, password string
		want            error
	}{
		{"not-an-email", "secret", ErrInvalidEmail},
		{"Alice <alice@example.com>", "secret", ErrInvalidEmail},
		{"alice@example.com", "", ErrInvalidPassword},
		{"alice@example.com", strings.Repeat("a", hashing.MaxPasswordLen+1), ErrInvalidPassword},
	}
	for _, tc := range tests {
		if _, err := h.svc.Register(context.Background(), tc.email, tc.password); !errors.Is(err, tc.want) {
			t.Errorf("Register(%q, len %d) err = %v, want %v", tc.email, len(tc.password), err, tc.want)
		}
	}
	if len(h.store.Users) != 0 {
		t.Fatalf("users written: %d", len(h.store.Users))
	}
}

func TestVerifyCredentials(t *testing.T) {
	h := newHarness(t)
	a := h.register(t, "alice@example.com", "secret")
	ctx := context.Background()

	got, err := h.svc.VerifyCredentials(ctx, "ALICE@example.com", "secret")
	if err != nil || got.ID != a.ID {
		t.Fatalf("VerifyCredentials = (%+v, %v)", got, err)
	}

	cases := map[string][2]string{
		"wrong password":    {"alice@example.com", "wrong"},
		"unknown email":     {"bob@example.com", "secret"},
		"malformed email":   {"not-an-email", "secret"},
		"empty password":    {"alice@example.com", ""},
		"oversize password": {"alice@example.com", strings.Repeat("a", hashing.MaxPasswordLen+1)},
	}
	for name, c := range cases {
		if _, err := h.svc.VerifyCredentials(ctx, c[0], c[1]); !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("%s: err = %v, want ErrInvalidCredentials", name, err)
		}
	}
}

func TestVerifyCredentialsRehashes(t *testing.T) {
	h := newHarness(t)
	a := h.register(t, "alice@example.com", "secret")
	before := h.store.Users[a.ID].HashedPassword

	stronger := testParams
	stronger.Iterations = 2
	svc, err := New(h.store, newHasher(t, stronger), h.verify, func() time.Time { return h.clock })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.VerifyCredentials(context.Background(), "alice@example.com", "secret"); err != nil {
		t.Fatalf("VerifyCredentials: %v", err)
	}

	after := h.store.Users[a.ID].HashedPassword
	if after == before || !strings.Contains(after, ",t=2,") {
		t.Fatalf("hash not upgraded: %q", after)
	}
	if _, err := svc.VerifyCredentials(context.Background(), "alice@example.com", "secret"); err != nil {
		t.Fatalf("login after rehash: %v", err)
	}
}

func TestDeactivate(t *testing.T) {
	h := newHarness(t)
	a := h.register(t, "alice@example.com", "secret")
	s1, s2 := h.login(t, a.ID), h.login(t, a.ID)
	ctx := context.Background()

	h.clock = h.clock.Add(time.Minute)
	deactivatedAt := h.clock
	if err := h.svc.Deactivate(ctx, a.ID); err != nil {
		t.Fatalf("Deactivate: %v", err)
	}

	if h.sessionValid(s1) || h.sessionValid(s2) {
		t.Fatal("session survived deactivation")
	}
	if h.store.LiveCount(a.ID) != 0 {
		t.Fatal("sessions not revoked")
	}
	if _, err := h.svc.VerifyCredentials(ctx, "alice@example.com", "secret"); !errors.Is(err, ErrDeactivated) {
		t.Fatalf("login err = %v, want ErrDeactivated", err)
	}
	if _, err := h.svc.VerifyCredentials(ctx, "alice@example.com", "wrong"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong-password login err = %v, want ErrInvalidCredentials", err)
	}

	h.clock = h.clock.Add(time.Minute)
	if err := h.svc.Deactivate(ctx, a.ID); err != nil {
		t.Fatalf("second Deactivate: %v", err)
	}
	got, _ := h.svc.Get(ctx, a.ID)
	if got.DeactivatedAt == nil || !got.DeactivatedAt.Equal(deactivatedAt) {
		t.Fatalf("deactivated_at = %v, want %v", got.DeactivatedAt, deactivatedAt)
	}

	if _, err := h.svc.Register(ctx, "alice@example.com", "secret"); !errors.Is(err, ErrEmailTaken) {
		t.Fatalf("re-register err = %v, want ErrEmailTaken", err)
	}
}

func TestDeactivateUnknownUser(t *testing.T) {
	h := newHarness(t)
	if err := h.svc.Deactivate(context.Background(), uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestChangePassword(t *testing.T) {
	h := newHarness(t)
	a := h.register(t, "alice@example.com", "old-secret")
	s1, s2 := h.login(t, a.ID), h.login(t, a.ID)
	ctx := context.Background()

	h.clock = h.clock.Add(time.Hour)
	if err := h.svc.ChangePassword(ctx, a.ID, "old-secret", "new-secret"); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}

	if _, err := h.svc.VerifyCredentials(ctx, "alice@example.com", "old-secret"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("old password err = %v", err)
	}
	if _, err := h.svc.VerifyCredentials(ctx, "alice@example.com", "new-secret"); err != nil {
		t.Fatalf("new password: %v", err)
	}
	if h.sessionValid(s1) || h.sessionValid(s2) {
		t.Fatal("session survived password change")
	}
	if got, _ := h.svc.Get(ctx, a.ID); !got.UpdatedAt.Equal(h.clock) {
		t.Fatalf("updated_at = %v, want %v", got.UpdatedAt, h.clock)
	}
}

func TestChangePasswordRejectsWithoutSideEffects(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name, current, next string
		want                error
	}{
		{"wrong current", "wrong", "new-secret", ErrInvalidCredentials},
		{"oversize current", strings.Repeat("a", hashing.MaxPasswordLen+1), "new-secret", ErrInvalidCredentials},
		{"empty new", "old-secret", "", ErrInvalidPassword},
		{"oversize new", "old-secret", strings.Repeat("a", hashing.MaxPasswordLen+1), ErrInvalidPassword},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			a := h.register(t, "alice@example.com", "old-secret")
			sess := h.login(t, a.ID)
			before := h.store.Users[a.ID].HashedPassword

			if err := h.svc.ChangePassword(ctx, a.ID, tc.current, tc.next); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if h.store.Users[a.ID].HashedPassword != before {
				t.Fatal("password changed")
			}
			if !h.sessionValid(sess) {
				t.Fatal("session revoked")
			}
		})
	}
}

func TestChangePasswordDeactivatedOrUnknown(t *testing.T) {
	h := newHarness(t)
	a := h.register(t, "alice@example.com", "old-secret")
	ctx := context.Background()

	if err := h.svc.ChangePassword(ctx, uuid.New(), "old-secret", "new-secret"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown user err = %v, want ErrNotFound", err)
	}
	if err := h.svc.Deactivate(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	before := h.store.Users[a.ID].HashedPassword
	if err := h.svc.ChangePassword(ctx, a.ID, "old-secret", "new-secret"); !errors.Is(err, ErrDeactivated) {
		t.Fatalf("deactivated err = %v, want ErrDeactivated", err)
	}
	if h.store.Users[a.ID].HashedPassword != before {
		t.Fatal("password changed on deactivated account")
	}
}

func TestGet(t *testing.T) {
	h := newHarness(t)
	a := h.register(t, "alice@example.com", "secret")

	got, err := h.svc.Get(context.Background(), a.ID)
	if err != nil || got != a {
		t.Fatalf("Get = (%+v, %v), want %+v", got, err, a)
	}
	if _, err := h.svc.Get(context.Background(), uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown err = %v, want ErrNotFound", err)
	}
}

func TestNewRejectsNilDependencies(t *testing.T) {
	h := newHarness(t)
	if _, err := New(nil, newHasher(t, testParams), h.verify, nil); !errors.Is(err, ErrNilDependency) {
		t.Fatalf("err = %v, want ErrNilDependency", err)
	}
	if _, err := New(h.store, newHasher(t, testParams), Verification{}, nil); !errors.Is(err, ErrNilDependency) {
		t.Fatalf("missing verification err = %v, want ErrNilDependency", err)
	}
}
