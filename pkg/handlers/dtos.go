package handlers

import (
	"time"

	"github.com/google/uuid"

	"go-auth/internal/account"
)

type Response[T any] struct {
	Data  T      `json:"data,omitzero"`
	Error string `json:"error,omitempty"`
}

type credentialsRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

type deactivateRequest struct {
	Password string `json:"password"`
}

type accountResponse struct {
	ID        uuid.UUID `json:"id"`
	Email     string    `json:"email"`
	CreatedAt time.Time `json:"created_at"`
}

type loginResponse struct {
	Account   accountResponse `json:"account"`
	ExpiresAt time.Time       `json:"expires_at"`
}

type healthResponse struct {
	Status string `json:"status"`
}

func toAccountResponse(a account.Account) accountResponse {
	return accountResponse{ID: a.ID, Email: a.Email, CreatedAt: a.CreatedAt}
}
