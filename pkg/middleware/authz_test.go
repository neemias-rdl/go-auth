package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"

	"go-auth/internal/session"
)

type fakeChecker struct {
	keys  map[string]bool
	err   error
	calls int
}

func (c *fakeChecker) Has(_ context.Context, _ uuid.UUID, key string) (bool, error) {
	c.calls++
	return c.keys[key], c.err
}

func TestRequirePermission(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	withAuth := func(r *http.Request) *http.Request {
		ctx := context.WithValue(r.Context(), authKey{}, Auth{Session: session.Session{UserID: uuid.New()}})
		return r.WithContext(ctx)
	}

	tests := []struct {
		name    string
		checker *fakeChecker
		keys    []string
		authed  bool
		want    int
	}{
		{"no session", &fakeChecker{}, []string{"a.b"}, false, http.StatusUnauthorized},
		{"missing", &fakeChecker{keys: map[string]bool{}}, []string{"a.b"}, true, http.StatusForbidden},
		{"has", &fakeChecker{keys: map[string]bool{"a.b": true}}, []string{"a.b"}, true, http.StatusNoContent},
		{"needs all", &fakeChecker{keys: map[string]bool{"a.b": true}}, []string{"a.b", "c.d"}, true, http.StatusForbidden},
		{"has all", &fakeChecker{keys: map[string]bool{"a.b": true, "c.d": true}}, []string{"a.b", "c.d"}, true, http.StatusNoContent},
		{"checker error", &fakeChecker{err: errors.New("db down")}, []string{"a.b"}, true, http.StatusInternalServerError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			if tt.authed {
				req = withAuth(req)
			}
			rec := httptest.NewRecorder()
			RequirePermission(tt.checker, tt.keys...)(ok).ServeHTTP(rec, req)
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d", rec.Code, tt.want)
			}
		})
	}
}

func TestRequirePermissionPanicsWithoutKeys(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic")
		}
	}()
	RequirePermission(&fakeChecker{})
}
