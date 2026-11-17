package session

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"go-auth/internal/store/storetest"
	"go-auth/internal/token"
)

type harness struct {
	svc   *Service
	store *storetest.Store
	clock time.Time
	user  uuid.UUID
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	tokens, err := token.New(bytes.Repeat([]byte{1}, token.MinPepperLen))
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{
		store: storetest.New(),
		clock: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		user:  uuid.New(),
	}
	h.svc, err = New(h.store, tokens, DefaultConfig, func() time.Time { return h.clock })
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *harness) advance(d time.Duration) { h.clock = h.clock.Add(d) }

func (h *harness) start(t *testing.T) string {
	t.Helper()
	raw, _, err := h.svc.Create(context.Background(), h.user)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	return raw
}

func (h *harness) mustAuth(t *testing.T, raw string) (Session, string) {
	t.Helper()
	sess, newRaw, err := h.svc.Authenticate(context.Background(), raw)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	return sess, newRaw
}

func (h *harness) mustFail(t *testing.T, raw string) {
	t.Helper()
	if _, _, err := h.svc.Authenticate(context.Background(), raw); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("Authenticate err = %v, want ErrInvalidSession", err)
	}
}

func TestCreate(t *testing.T) {
	h := newHarness(t)
	raw, sess, err := h.svc.Create(context.Background(), h.user)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if raw == "" || sess.UserID != h.user {
		t.Fatalf("Create = (%q, %+v)", raw, sess)
	}
	if !sess.StartedAt.Equal(h.clock) || !sess.ExpiresAt.Equal(h.clock.Add(DefaultConfig.AbsoluteTTL)) {
		t.Fatalf("unexpected timestamps: %+v", sess)
	}
	for key := range h.store.Rows {
		if key == raw {
			t.Fatal("raw token stored")
		}
	}
}

func TestAuthenticateRejectsUnknownAndMalformed(t *testing.T) {
	h := newHarness(t)
	h.start(t)
	h.mustFail(t, "not-a-token")
	other, _, _ := newHarness(t).svc.tokens.GenerateToken()
	h.mustFail(t, other)
}

func TestActivityTouchIsThrottled(t *testing.T) {
	h := newHarness(t)
	raw := h.start(t)

	h.advance(30 * time.Second)
	h.mustAuth(t, raw)
	if h.store.Touches != 0 {
		t.Fatalf("touched within TouchInterval")
	}

	h.advance(time.Minute)
	sess, newRaw := h.mustAuth(t, raw)
	if h.store.Touches != 1 || !sess.LastSeenAt.Equal(h.clock) || newRaw != "" {
		t.Fatalf("touches=%d lastSeen=%v newRaw=%q", h.store.Touches, sess.LastSeenAt, newRaw)
	}
}

func TestActivityRotates(t *testing.T) {
	h := newHarness(t)
	raw := h.start(t)
	started := h.clock

	h.advance(DefaultConfig.RotateEvery)
	sess, newRaw := h.mustAuth(t, raw)
	if newRaw == "" || newRaw == raw {
		t.Fatalf("expected a new raw ID, got %q", newRaw)
	}
	if !sess.StartedAt.Equal(started) || !sess.ExpiresAt.Equal(started.Add(DefaultConfig.AbsoluteTTL)) {
		t.Fatalf("rotation changed deadlines: %+v", sess)
	}
	if _, again := h.mustAuth(t, newRaw); again != "" {
		t.Fatal("new ID rotated again immediately")
	}
}

func TestRotationGrace(t *testing.T) {
	h := newHarness(t)
	raw := h.start(t)
	h.advance(DefaultConfig.RotateEvery)
	_, newRaw := h.mustAuth(t, raw)

	h.advance(DefaultConfig.RotationGrace / 2)
	sess, again := h.mustAuth(t, raw)
	if again != "" || sess.UserID != h.user {
		t.Fatalf("old ID in grace = (%+v, %q)", sess, again)
	}

	h.advance(DefaultConfig.RotationGrace)
	h.mustFail(t, raw)
	h.mustAuth(t, newRaw)
}

func TestConcurrentRotationReturnsNoNewID(t *testing.T) {
	h := newHarness(t)
	raw := h.start(t)
	h.advance(DefaultConfig.RotateEvery)
	hash, _ := h.svc.tokens.Hash(raw)

	_, first, err := h.svc.rotate(context.Background(), hash, h.clock)
	if err != nil || first == "" {
		t.Fatalf("first rotate = (%q, %v)", first, err)
	}
	_, second, err := h.svc.rotate(context.Background(), hash, h.clock)
	if err != nil || second != "" {
		t.Fatalf("second rotate = (%q, %v), want no new ID", second, err)
	}
	if n := h.store.LiveCount(h.user); n != 1 {
		t.Fatalf("live sessions = %d, want 1", n)
	}
}

func TestRotateForced(t *testing.T) {
	h := newHarness(t)
	raw := h.start(t)

	newRaw, _, err := h.svc.Rotate(context.Background(), raw)
	if err != nil || newRaw == "" {
		t.Fatalf("Rotate = (%q, %v)", newRaw, err)
	}
	if _, _, err := h.svc.Rotate(context.Background(), raw); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("Rotate old ID err = %v, want ErrInvalidSession", err)
	}
	h.mustAuth(t, newRaw)
}

func TestIdleTimeout(t *testing.T) {
	h := newHarness(t)
	raw := h.start(t)

	h.advance(DefaultConfig.IdleTTL - time.Second)
	h.mustAuth(t, raw)

	h.advance(DefaultConfig.IdleTTL)
	h.mustFail(t, raw)
}

func TestAbsoluteTimeoutSurvivesRotations(t *testing.T) {
	h := newHarness(t)
	raw := h.start(t)

	deadline := h.clock.Add(DefaultConfig.AbsoluteTTL)
	rotations := 0
	for h.clock.Add(DefaultConfig.RotateEvery).Before(deadline) {
		h.advance(DefaultConfig.RotateEvery)
		if _, newRaw := h.mustAuth(t, raw); newRaw != "" {
			raw = newRaw
			rotations++
		}
	}
	if rotations < 90 {
		t.Fatalf("rotations = %d, want the session kept active all day", rotations)
	}
	h.clock = deadline
	h.mustFail(t, raw)
}

func TestEndRevokesChain(t *testing.T) {
	h := newHarness(t)
	raw := h.start(t)
	h.advance(DefaultConfig.RotateEvery)
	_, newRaw := h.mustAuth(t, raw)

	if err := h.svc.End(context.Background(), raw); err != nil {
		t.Fatalf("End: %v", err)
	}
	h.mustFail(t, raw)
	h.mustFail(t, newRaw)
}

func TestEndAll(t *testing.T) {
	h := newHarness(t)
	a, b := h.start(t), h.start(t)

	if err := h.svc.EndAll(context.Background(), h.user); err != nil {
		t.Fatalf("EndAll: %v", err)
	}
	h.mustFail(t, a)
	h.mustFail(t, b)
}

func TestCleanup(t *testing.T) {
	h := newHarness(t)
	h.start(t)
	live := h.start(t)

	h.advance(DefaultConfig.Retention + DefaultConfig.IdleTTL)
	live = h.start(t)

	n, err := h.svc.Cleanup(context.Background())
	if err != nil || n != 2 {
		t.Fatalf("Cleanup = (%d, %v), want 2", n, err)
	}
	h.mustAuth(t, live)
}

func TestNewRejectsBadInput(t *testing.T) {
	tokens, _ := token.New(bytes.Repeat([]byte{1}, token.MinPepperLen))
	if _, err := New(nil, tokens, DefaultConfig, nil); !errors.Is(err, ErrNilDependency) {
		t.Fatalf("nil store err = %v", err)
	}
	bad := DefaultConfig
	bad.IdleTTL = 0
	if _, err := New(storetest.New(), tokens, bad, nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("bad config err = %v", err)
	}
}
