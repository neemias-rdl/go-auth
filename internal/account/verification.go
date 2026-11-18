package account

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"go-auth/internal/mail"
	"go-auth/internal/store/db"
	"go-auth/internal/token"
)

var errNotIssued = errors.New("account: verification token not issued")

const (
	verificationSubject = "Verify your email"
	sendTimeout         = 5 * time.Second
)

type Verification struct {
	Tokens  *token.Hasher
	Mailer  mail.Mailer
	BaseURL *url.URL
	TTL     time.Duration
}

func (v Verification) valid() bool {
	return v.Tokens != nil && v.Mailer != nil && v.BaseURL != nil && v.TTL > 0
}

func (v Verification) link(rawToken string) string {
	u := v.BaseURL.JoinPath("auth", "verify")
	u.RawQuery = url.Values{"token": {rawToken}}.Encode()
	return u.String()
}

func (s *Service) VerifyEmail(ctx context.Context, rawToken string) error {
	hash, err := s.verify.Tokens.Hash(rawToken)
	if err != nil {
		return ErrInvalidToken
	}
	n, err := s.store.VerifyUserByTokenHash(ctx, db.VerifyUserByTokenHashParams{Now: s.now(), TokenHash: hash})
	if err != nil {
		return fmt.Errorf("account: verify email: %w", err)
	}
	if n == 0 {
		return ErrInvalidToken
	}
	return nil
}

func (s *Service) ResendVerification(ctx context.Context, email string) error {
	email, err := NormalizeEmail(email)
	if err != nil {
		return err
	}
	u, err := s.store.GetUserByEmail(ctx, email)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("account: lookup: %w", err)
	}
	if u.VerifiedAt != nil || u.DeactivatedAt != nil {
		return nil
	}

	rawToken, err := s.issueVerificationToken(ctx, s.store, u.ID)
	if errors.Is(err, errNotIssued) {
		return nil
	}
	if err != nil {
		return err
	}
	s.sendVerification(ctx, u.Email, rawToken)
	return nil
}

func (s *Service) issueVerificationToken(ctx context.Context, q db.Querier, userID uuid.UUID) (string, error) {
	raw, hash, err := s.verify.Tokens.GenerateToken()
	if err != nil {
		return "", fmt.Errorf("account: generate verification token: %w", err)
	}
	now := s.now()
	n, err := q.SetVerificationToken(ctx, db.SetVerificationTokenParams{
		TokenHash: hash,
		ExpiresAt: now.Add(s.verify.TTL),
		Now:       now,
		ID:        userID,
	})
	if err != nil {
		return "", fmt.Errorf("account: set verification token: %w", err)
	}
	if n == 0 {
		return "", errNotIssued
	}
	return raw, nil
}

func (s *Service) sendVerification(ctx context.Context, to, rawToken string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sendTimeout)
	defer cancel()

	body := "Confirm your email address by opening this link:\n\n" +
		s.verify.link(rawToken) + "\n\n" +
		"The link expires in " + humanDuration(s.verify.TTL) + ". If you didn't create an account, ignore this email.\n"
	if err := s.verify.Mailer.Send(ctx, to, verificationSubject, body); err != nil {
		slog.WarnContext(ctx, "verification email failed", "err", err)
	}
}

func humanDuration(d time.Duration) string {
	unit := func(n int64, name string) string {
		if n == 1 {
			return "1 " + name
		}
		return fmt.Sprintf("%d %ss", n, name)
	}
	switch {
	case d%time.Hour == 0:
		return unit(int64(d/time.Hour), "hour")
	case d%time.Minute == 0:
		return unit(int64(d/time.Minute), "minute")
	default:
		return d.String()
	}
}
