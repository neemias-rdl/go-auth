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

type resendVerificationRequest struct {
	Email string `json:"email"`
}

type verifyResponse struct {
	Verified bool `json:"verified"`
}

type accountResponse struct {
	ID        uuid.UUID `json:"id"`
	Email     string    `json:"email"`
	Verified  bool      `json:"verified"`
	CreatedAt time.Time `json:"created_at"`
}

type meResponse struct {
	accountResponse
	Permissions []string `json:"permissions"`
}

type createPermissionRequest struct {
	Key string `json:"key"`
}

type permissionResponse struct {
	Key string `json:"key"`
}

type permissionsResponse struct {
	Permissions []string `json:"permissions"`
}

type loginResponse struct {
	Account   accountResponse `json:"account"`
	ExpiresAt time.Time       `json:"expires_at"`
}

type healthResponse struct {
	Status string `json:"status"`
}

func toAccountResponse(a account.Account) accountResponse {
	return accountResponse{ID: a.ID, Email: a.Email, Verified: a.Verified(), CreatedAt: a.CreatedAt}
}
