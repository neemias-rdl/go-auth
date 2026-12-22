package middleware

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/google/uuid"
)

var errNoSession = errors.New("middleware: RequirePermission used without RequireSession")

type PermissionChecker interface {
	Has(ctx context.Context, userID uuid.UUID, key string) (bool, error)
}

// RequirePermission requires every one of keys. It must run inside RequireSession.
func RequirePermission(checker PermissionChecker, keys ...string) func(http.Handler) http.Handler {
	if len(keys) == 0 {
		panic("middleware: RequirePermission needs at least one key")
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			auth, ok := FromContext(r.Context())
			if !ok {
				RecordError(r.Context(), errNoSession)
				writeError(w, http.StatusUnauthorized, "authentication required")
				return
			}
			for _, key := range keys {
				has, err := checker.Has(r.Context(), auth.Session.UserID, key)
				if err != nil {
					RecordError(r.Context(), err)
					writeError(w, http.StatusInternalServerError, "internal error")
					return
				}
				if !has {
					RecordError(r.Context(), fmt.Errorf("middleware: missing permission %q", key))
					writeError(w, http.StatusForbidden, "forbidden")
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}
