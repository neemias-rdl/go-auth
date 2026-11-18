package account

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRegisterStartsUnverifiedAndSendsLink(t *testing.T) {
	h := newHarness(t)
	a := h.registerUnverified(t, "alice@example.com", "secret")

	if a.Verified() {
		t.Fatal("new account is verified")
	}
	u := h.store.Users[a.ID]
	if u.VerificationTokenHash == nil || u.VerificationExpiresAt == nil || !u.VerificationExpiresAt.Equal(h.clock.Add(24*time.Hour)) {
		t.Fatalf("token not stored: %+v", u)
	}
	if h.store.TXs != 1 {
		t.Fatalf("TXs = %d, want 1", h.store.TXs)
	}

	if len(h.mailer.sent) != 1 {
		t.Fatalf("sent %d emails, want 1", len(h.mailer.sent))
	}
	m := h.mailer.sent[0]
	raw := h.mailer.lastToken(t)
	if m.to != "alice@example.com" || m.subject != verificationSubject ||
		!strings.Contains(m.body, "https://auth.example.com/auth/verify?token="+raw) ||
		!strings.Contains(m.body, "24 hours") {
		t.Fatalf("unexpected email: %+v", m)
	}
	if bytes.Contains(u.VerificationTokenHash, []byte(raw)) {
		t.Fatal("raw token stored")
	}
}

func TestVerifyEmail(t *testing.T) {
	h := newHarness(t)
	a := h.registerUnverified(t, "alice@example.com", "secret")
	ctx := context.Background()
	raw := h.mailer.lastToken(t)

	if _, err := h.svc.VerifyCredentials(ctx, "alice@example.com", "secret"); !errors.Is(err, ErrUnverified) {
		t.Fatalf("login before verify err = %v, want ErrUnverified", err)
	}
	if _, err := h.svc.VerifyCredentials(ctx, "alice@example.com", "wrong"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong password err = %v, want ErrInvalidCredentials", err)
	}

	h.clock = h.clock.Add(time.Hour)
	if err := h.svc.VerifyEmail(ctx, raw); err != nil {
		t.Fatalf("VerifyEmail: %v", err)
	}
	got, _ := h.svc.Get(ctx, a.ID)
	if !got.Verified() || !got.VerifiedAt.Equal(h.clock) {
		t.Fatalf("verified_at = %v, want %v", got.VerifiedAt, h.clock)
	}
	if u := h.store.Users[a.ID]; u.VerificationTokenHash != nil || u.VerificationExpiresAt != nil {
		t.Fatal("token not cleared")
	}
	if _, err := h.svc.VerifyCredentials(ctx, "alice@example.com", "secret"); err != nil {
		t.Fatalf("login after verify: %v", err)
	}

	if err := h.svc.VerifyEmail(ctx, raw); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("reused token err = %v, want ErrInvalidToken", err)
	}
}

func TestVerifyEmailRejects(t *testing.T) {
	ctx := context.Background()

	t.Run("malformed and unknown", func(t *testing.T) {
		h := newHarness(t)
		h.registerUnverified(t, "alice@example.com", "secret")
		other, _, _ := h.verify.Tokens.GenerateToken()
		for _, raw := range []string{"", "short", strings.Repeat("!", 43), other} {
			if err := h.svc.VerifyEmail(ctx, raw); !errors.Is(err, ErrInvalidToken) {
				t.Errorf("VerifyEmail(%q) err = %v, want ErrInvalidToken", raw, err)
			}
		}
	})

	t.Run("expired", func(t *testing.T) {
		h := newHarness(t)
		a := h.registerUnverified(t, "alice@example.com", "secret")
		h.clock = h.clock.Add(24 * time.Hour)
		if err := h.svc.VerifyEmail(ctx, h.mailer.lastToken(t)); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("err = %v, want ErrInvalidToken", err)
		}
		if got, _ := h.svc.Get(ctx, a.ID); got.Verified() {
			t.Fatal("expired token verified account")
		}
	})

	t.Run("deactivated", func(t *testing.T) {
		h := newHarness(t)
		a := h.registerUnverified(t, "alice@example.com", "secret")
		if err := h.svc.Deactivate(ctx, a.ID); err != nil {
			t.Fatal(err)
		}
		if err := h.svc.VerifyEmail(ctx, h.mailer.lastToken(t)); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("err = %v, want ErrInvalidToken", err)
		}
	})
}

func TestRegisterSucceedsWhenSendFails(t *testing.T) {
	h := newHarness(t)
	h.mailer.err = errors.New("smtp down")
	a := h.registerUnverified(t, "alice@example.com", "secret")
	if h.store.Users[a.ID].VerificationTokenHash == nil {
		t.Fatal("token not stored")
	}
}

func TestRegisterDuplicateSendsNoEmail(t *testing.T) {
	h := newHarness(t)
	h.registerUnverified(t, "alice@example.com", "secret")
	if _, err := h.svc.Register(context.Background(), "ALICE@example.com", "x"); !errors.Is(err, ErrEmailTaken) {
		t.Fatalf("err = %v, want ErrEmailTaken", err)
	}
	if len(h.mailer.sent) != 1 {
		t.Fatalf("sent %d emails, want 1", len(h.mailer.sent))
	}
}

func TestResendVerification(t *testing.T) {
	h := newHarness(t)
	a := h.registerUnverified(t, "alice@example.com", "secret")
	ctx := context.Background()
	first := h.mailer.lastToken(t)

	h.clock = h.clock.Add(23 * time.Hour)
	if err := h.svc.ResendVerification(ctx, " Alice@Example.com "); err != nil {
		t.Fatalf("ResendVerification: %v", err)
	}
	if len(h.mailer.sent) != 2 {
		t.Fatalf("sent %d emails, want 2", len(h.mailer.sent))
	}
	second := h.mailer.lastToken(t)
	if second == first {
		t.Fatal("token not rotated")
	}
	if exp := h.store.Users[a.ID].VerificationExpiresAt; !exp.Equal(h.clock.Add(24 * time.Hour)) {
		t.Fatalf("expires_at = %v", exp)
	}
	if err := h.svc.VerifyEmail(ctx, first); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("old token err = %v, want ErrInvalidToken", err)
	}
	if err := h.svc.VerifyEmail(ctx, second); err != nil {
		t.Fatalf("new token: %v", err)
	}
}

func TestResendVerificationIsSilent(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.register(t, "verified@example.com", "secret")
	d := h.registerUnverified(t, "deactivated@example.com", "secret")
	if err := h.svc.Deactivate(ctx, d.ID); err != nil {
		t.Fatal(err)
	}
	sent := len(h.mailer.sent)

	for _, email := range []string{"unknown@example.com", "verified@example.com", "deactivated@example.com"} {
		if err := h.svc.ResendVerification(ctx, email); err != nil {
			t.Errorf("ResendVerification(%q) err = %v, want nil", email, err)
		}
	}
	if len(h.mailer.sent) != sent {
		t.Fatalf("sent %d extra emails", len(h.mailer.sent)-sent)
	}
	if err := h.svc.ResendVerification(ctx, "not-an-email"); !errors.Is(err, ErrInvalidEmail) {
		t.Fatalf("invalid email err = %v, want ErrInvalidEmail", err)
	}
}

func TestHumanDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{
		time.Hour:        "1 hour",
		24 * time.Hour:   "24 hours",
		30 * time.Minute: "30 minutes",
		90 * time.Second: "1m30s",
	} {
		if got := humanDuration(d); got != want {
			t.Errorf("humanDuration(%v) = %q, want %q", d, got, want)
		}
	}
}
