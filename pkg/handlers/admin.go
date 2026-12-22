package handlers

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/google/uuid"

	"go-auth/internal/account"
	"go-auth/internal/authz"
	"go-auth/internal/pageable"
	"go-auth/pkg/middleware"
)

var (
	errInvalidUserID = errors.New("handlers: invalid user id")
	errInvalidLimit  = errors.New("handlers: invalid limit")
)

func (h *Handler) listUsers(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	params := pageable.PageParams{After: query.Get("after")}
	if query.Has("limit") {
		limit, err := strconv.Atoi(query.Get("limit"))
		if err != nil || limit < 1 {
			middleware.RecordError(r.Context(), fmt.Errorf("%w: %q", errInvalidLimit, query.Get("limit")))
			writeError(w, http.StatusBadRequest, "invalid limit")
			return
		}
		params.Limit = limit
	}

	var (
		page pageable.Page[account.Account]
		err  error
	)
	if query.Has("q") {
		page, err = h.accounts.Search(r.Context(), query.Get("q"), params)
	} else {
		page, err = h.accounts.List(r.Context(), params)
	}
	if err != nil {
		writeAccountError(w, r, err)
		return
	}
	writeData(w, http.StatusOK, toUsersResponse(page))
}

func (h *Handler) listPermissions(w http.ResponseWriter, r *http.Request) {
	keys, err := h.authz.ListPermissions(r.Context())
	if err != nil {
		internalError(w, r, err)
		return
	}
	writeData(w, http.StatusOK, permissionsResponse{Permissions: keys})
}

func (h *Handler) createPermission(w http.ResponseWriter, r *http.Request) {
	var req createPermissionRequest
	if !decode(w, r, &req) {
		return
	}
	if err := h.authz.CreatePermission(r.Context(), req.Key); err != nil {
		writeAuthzError(w, r, err)
		return
	}
	writeData(w, http.StatusCreated, permissionResponse{Key: req.Key})
}

func (h *Handler) deletePermission(w http.ResponseWriter, r *http.Request) {
	if err := h.authz.DeletePermission(r.Context(), r.PathValue("key")); err != nil {
		writeAuthzError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) listUserPermissions(w http.ResponseWriter, r *http.Request) {
	userID, ok := pathUserID(w, r)
	if !ok {
		return
	}
	keys, err := h.authz.ListForUser(r.Context(), userID)
	if err != nil {
		writeAuthzError(w, r, err)
		return
	}
	writeData(w, http.StatusOK, permissionsResponse{Permissions: keys})
}

func (h *Handler) grantPermission(w http.ResponseWriter, r *http.Request) {
	userID, ok := pathUserID(w, r)
	if !ok {
		return
	}
	if err := h.authz.Grant(r.Context(), userID, r.PathValue("key")); err != nil {
		writeAuthzError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) revokePermission(w http.ResponseWriter, r *http.Request) {
	userID, ok := pathUserID(w, r)
	if !ok {
		return
	}
	if err := h.authz.Revoke(r.Context(), userID, r.PathValue("key")); err != nil {
		writeAuthzError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func pathUserID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	raw := r.PathValue("id")
	id, err := uuid.Parse(raw)
	if err != nil {
		middleware.RecordError(r.Context(), fmt.Errorf("%w: %q", errInvalidUserID, raw))
		writeError(w, http.StatusBadRequest, "invalid user id")
		return uuid.UUID{}, false
	}
	return id, true
}

func writeAuthzError(w http.ResponseWriter, r *http.Request, err error) {
	middleware.RecordError(r.Context(), err)
	switch {
	case errors.Is(err, authz.ErrInvalidKey):
		writeError(w, http.StatusBadRequest, "invalid permission key")
	case errors.Is(err, authz.ErrPermissionNotFound):
		writeError(w, http.StatusNotFound, "permission not found")
	case errors.Is(err, authz.ErrUserNotFound):
		writeError(w, http.StatusNotFound, "user not found")
	case errors.Is(err, authz.ErrPermissionExists):
		writeError(w, http.StatusConflict, "permission already exists")
	case errors.Is(err, authz.ErrBuiltinPermission):
		writeError(w, http.StatusConflict, "built-in permission cannot be deleted")
	default:
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}
