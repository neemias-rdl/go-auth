package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"time"

	"go-auth/internal/account"
	"go-auth/internal/authz"
	"go-auth/internal/ratelimit"
	"go-auth/internal/session"
	"go-auth/pkg/middleware"
)

const (
	maxBodyBytes  = 16 << 10
	healthTimeout = 2 * time.Second
)

var errUnsupportedMediaType = errors.New("handlers: content type must be application/json")

type Pinger interface {
	Ping(ctx context.Context) error
}

type Handler struct {
	accounts       *account.Service
	sessions       *session.Service
	authz          *authz.Service
	limiter        *ratelimit.Service
	limits         ratelimit.Config
	db             Pinger
	cookie         middleware.CookieConfig
	trustedProxies []netip.Prefix
}

func New(accounts *account.Service, sessions *session.Service, perms *authz.Service, limiter *ratelimit.Service, db Pinger, cookie middleware.CookieConfig, trustedProxies []netip.Prefix) *Handler {
	return &Handler{
		accounts:       accounts,
		sessions:       sessions,
		authz:          perms,
		limiter:        limiter,
		limits:         limiter.Config(),
		db:             db,
		cookie:         cookie,
		trustedProxies: trustedProxies,
	}
}

func (h *Handler) Routes() http.Handler {
	auth := middleware.RequireSession(h.sessions, h.cookie)
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", h.health)
	mux.HandleFunc("POST /auth/register", h.register)
	mux.HandleFunc("POST /auth/login", h.login)
	mux.HandleFunc("GET /auth/verify", h.verifyEmail)
	mux.HandleFunc("POST /auth/verify/resend", h.resendVerification)
	mux.Handle("POST /auth/logout", auth(http.HandlerFunc(h.logout)))
	mux.Handle("POST /auth/logout-all", auth(http.HandlerFunc(h.logoutAll)))
	mux.Handle("GET /auth/me", auth(http.HandlerFunc(h.me)))
	mux.Handle("POST /auth/password", auth(http.HandlerFunc(h.changePassword)))
	mux.Handle("POST /auth/deactivate", auth(http.HandlerFunc(h.deactivate)))

	admin := func(fn http.HandlerFunc) http.Handler {
		return auth(middleware.RequirePermission(h.authz, authz.PermManage)(fn))
	}
	mux.Handle("GET /admin/permissions", admin(h.listPermissions))
	mux.Handle("POST /admin/permissions", admin(h.createPermission))
	mux.Handle("DELETE /admin/permissions/{key}", admin(h.deletePermission))
	mux.Handle("GET /admin/users", admin(h.listUsers))
	mux.Handle("GET /admin/users/{id}/permissions", admin(h.listUserPermissions))
	mux.Handle("PUT /admin/users/{id}/permissions/{key}", admin(h.grantPermission))
	mux.Handle("DELETE /admin/users/{id}/permissions/{key}", admin(h.revokePermission))

	return mux
}

func (h *Handler) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), healthTimeout)
	defer cancel()
	if err := h.db.Ping(ctx); err != nil {
		middleware.RecordError(r.Context(), err)
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	middleware.Quiet(r.Context())
	writeData(w, http.StatusOK, healthResponse{Status: "ok"})
}

func (h *Handler) register(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r, h.limits.RegisterIP, h.clientKey(r)) {
		return
	}
	var req credentialsRequest
	if !decode(w, r, &req) {
		return
	}
	acc, err := h.accounts.Register(r.Context(), req.Email, req.Password)
	if err != nil {
		writeAccountError(w, r, err)
		return
	}
	writeData(w, http.StatusCreated, toAccountResponse(acc))
}

func (h *Handler) login(w http.ResponseWriter, r *http.Request) {
	client := h.clientKey(r)
	if !h.allow(w, r, h.limits.LoginIP, client) {
		return
	}
	var req credentialsRequest
	if !decode(w, r, &req) {
		return
	}

	email, emailErr := account.NormalizeEmail(req.Email)
	if emailErr == nil && (!h.allow(w, r, h.limits.LoginIPEmail, client, email) || !h.allow(w, r, h.limits.LoginEmail, email)) {
		return
	}
	acc, err := h.accounts.VerifyCredentials(r.Context(), req.Email, req.Password)
	if err != nil {
		writeAccountError(w, r, err)
		return
	}
	if err := h.limiter.Reset(r.Context(), h.limits.LoginIPEmail, client, email); err != nil {
		internalError(w, r, err)
		return
	}
	h.startSession(w, r, acc, http.StatusOK)
}

func (h *Handler) verifyEmail(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r, h.limits.VerifyIP, h.clientKey(r)) {
		return
	}
	if err := h.accounts.VerifyEmail(r.Context(), r.URL.Query().Get("token")); err != nil {
		writeAccountError(w, r, err)
		return
	}
	writeData(w, http.StatusOK, verifyResponse{Verified: true})
}

func (h *Handler) resendVerification(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r, h.limits.ResendIP, h.clientKey(r)) {
		return
	}
	var req resendVerificationRequest
	if !decode(w, r, &req) {
		return
	}
	email, err := account.NormalizeEmail(req.Email)
	if err != nil {
		writeAccountError(w, r, err)
		return
	}
	if !h.allow(w, r, h.limits.ResendEmail, email) {
		return
	}
	if err := h.accounts.ResendVerification(r.Context(), email); err != nil {
		writeAccountError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	auth, _ := middleware.FromContext(r.Context())
	if err := h.sessions.End(r.Context(), auth.Token); err != nil {
		internalError(w, r, err)
		return
	}
	middleware.ClearSessionCookie(w, h.cookie)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) logoutAll(w http.ResponseWriter, r *http.Request) {
	auth, _ := middleware.FromContext(r.Context())
	if err := h.sessions.EndAll(r.Context(), auth.Session.UserID); err != nil {
		internalError(w, r, err)
		return
	}
	middleware.ClearSessionCookie(w, h.cookie)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) me(w http.ResponseWriter, r *http.Request) {
	auth, _ := middleware.FromContext(r.Context())
	acc, err := h.accounts.Get(r.Context(), auth.Session.UserID)
	if err != nil {
		writeAccountError(w, r, err)
		return
	}
	perms, err := h.authz.List(r.Context(), auth.Session.UserID)
	if err != nil {
		internalError(w, r, err)
		return
	}
	writeData(w, http.StatusOK, meResponse{accountResponse: toAccountResponse(acc), Permissions: perms})
}

func (h *Handler) changePassword(w http.ResponseWriter, r *http.Request) {
	var req changePasswordRequest
	if !decode(w, r, &req) {
		return
	}
	auth, _ := middleware.FromContext(r.Context())
	if !h.allow(w, r, h.limits.PasswordUser, auth.Session.UserID.String()) {
		return
	}
	if err := h.accounts.ChangePassword(r.Context(), auth.Session.UserID, req.CurrentPassword, req.NewPassword); err != nil {
		writeAccountError(w, r, err)
		return
	}
	acc, err := h.accounts.Get(r.Context(), auth.Session.UserID)
	if err != nil {
		writeAccountError(w, r, err)
		return
	}
	h.startSession(w, r, acc, http.StatusOK)
}

func (h *Handler) deactivate(w http.ResponseWriter, r *http.Request) {
	var req deactivateRequest
	if !decode(w, r, &req) {
		return
	}
	auth, _ := middleware.FromContext(r.Context())
	if !h.allow(w, r, h.limits.PasswordUser, auth.Session.UserID.String()) {
		return
	}
	acc, err := h.accounts.Get(r.Context(), auth.Session.UserID)
	if err != nil {
		writeAccountError(w, r, err)
		return
	}
	if _, err := h.accounts.VerifyCredentials(r.Context(), acc.Email, req.Password); err != nil {
		writeAccountError(w, r, err)
		return
	}
	if err := h.accounts.Deactivate(r.Context(), acc.ID); err != nil {
		writeAccountError(w, r, err)
		return
	}
	middleware.ClearSessionCookie(w, h.cookie)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) startSession(w http.ResponseWriter, r *http.Request, acc account.Account, status int) {
	token, sess, err := h.sessions.Create(r.Context(), acc.ID)
	if err != nil {
		internalError(w, r, err)
		return
	}
	middleware.SetSessionCookie(w, h.cookie, token, sess.ExpiresAt)
	writeData(w, status, loginResponse{Account: toAccountResponse(acc), ExpiresAt: sess.ExpiresAt})
}

func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	ct := r.Header.Get("Content-Type")
	if mt, _, err := mime.ParseMediaType(ct); err != nil || mt != "application/json" {
		middleware.RecordError(r.Context(), fmt.Errorf("%w: got %q", errUnsupportedMediaType, ct))
		writeError(w, http.StatusUnsupportedMediaType, "unsupported media type")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		middleware.RecordError(r.Context(), fmt.Errorf("handlers: decode body: %w", err))
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return false
		}
		writeError(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		middleware.RecordError(r.Context(), errors.New("handlers: decode body: trailing data after JSON value"))
		writeError(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	return true
}

func writeAccountError(w http.ResponseWriter, r *http.Request, err error) {
	middleware.RecordError(r.Context(), err)
	switch {
	case errors.Is(err, account.ErrInvalidEmail):
		writeError(w, http.StatusBadRequest, "invalid email")
	case errors.Is(err, account.ErrInvalidPassword):
		writeError(w, http.StatusBadRequest, "invalid password")
	case errors.Is(err, account.ErrEmailTaken):
		writeError(w, http.StatusConflict, "email already registered")
	case errors.Is(err, account.ErrInvalidCredentials):
		writeError(w, http.StatusUnauthorized, "invalid credentials")
	case errors.Is(err, account.ErrDeactivated):
		writeError(w, http.StatusForbidden, "account deactivated")
	case errors.Is(err, account.ErrUnverified):
		writeError(w, http.StatusForbidden, "email not verified")
	case errors.Is(err, account.ErrInvalidToken):
		writeError(w, http.StatusBadRequest, "invalid or expired verification link")
	case errors.Is(err, account.ErrInvalidQuery):
		writeError(w, http.StatusBadRequest, "invalid search query")
	case errors.Is(err, account.ErrInvalidCursor):
		writeError(w, http.StatusBadRequest, "invalid page cursor")
	case errors.Is(err, account.ErrNotFound):
		writeError(w, http.StatusNotFound, "account not found")
	default:
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}

func internalError(w http.ResponseWriter, r *http.Request, err error) {
	middleware.RecordError(r.Context(), err)
	writeError(w, http.StatusInternalServerError, "internal error")
}

func writeData[T any](w http.ResponseWriter, status int, data T) {
	writeResponse(w, status, Response[T]{Data: data})
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeResponse(w, status, Response[struct{}]{Error: msg})
}

func writeResponse[T any](w http.ResponseWriter, status int, resp Response[T]) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}
