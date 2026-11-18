package account

import (
	"errors"
	"net/mail"
	"strings"
	"time"

	"github.com/google/uuid"

	"go-auth/internal/hashing"
	"go-auth/internal/store/db"
)

var (
	ErrInvalidEmail       = errors.New("account: invalid email")
	ErrInvalidPassword    = errors.New("account: invalid password")
	ErrEmailTaken         = errors.New("account: email already registered")
	ErrInvalidCredentials = errors.New("account: invalid credentials")
	ErrDeactivated        = errors.New("account: account is deactivated")
	ErrNotFound           = errors.New("account: account not found")
	ErrUnverified         = errors.New("account: email not verified")
	ErrInvalidToken       = errors.New("account: invalid or expired verification token")
)

const MaxEmailLen = 254

type Account struct {
	ID            uuid.UUID
	Email         string
	CreatedAt     time.Time
	UpdatedAt     time.Time
	DeactivatedAt *time.Time
	VerifiedAt    *time.Time
}

func (a Account) Active() bool {
	return a.DeactivatedAt == nil
}

func (a Account) Verified() bool {
	return a.VerifiedAt != nil
}

func NormalizeEmail(email string) (string, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || len(email) > MaxEmailLen {
		return "", ErrInvalidEmail
	}
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Name != "" || addr.Address != email {
		return "", ErrInvalidEmail
	}
	return email, nil
}

func validatePassword(password string) error {
	if password == "" || len(password) > hashing.MaxPasswordLen {
		return ErrInvalidPassword
	}
	return nil
}

func toAccount(u db.User) Account {
	return Account{
		ID:            u.ID,
		Email:         u.Email,
		CreatedAt:     u.CreatedAt,
		UpdatedAt:     u.UpdatedAt,
		DeactivatedAt: u.DeactivatedAt,
		VerifiedAt:    u.VerifiedAt,
	}
}
