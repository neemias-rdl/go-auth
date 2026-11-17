package middleware

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"go-auth/internal/session"
)

type CookieConfig struct {
	Name   string
	Secure bool
}

const (
	HostCookieName     = "__Host-session"
	InsecureCookieName = "session"
)

var errMissingToken = errors.New("middleware: no session token in request")

var DefaultCookieConfig = CookieConfig{Name: HostCookieName, Secure: true}

type Auth struct {
	Session session.Session
	Token   string
}

type authKey struct{}

func FromContext(ctx context.Context) (Auth, bool) {
	a, ok := ctx.Value(authKey{}).(Auth)
	return a, ok
}

func TokenFromRequest(r *http.Request, cfg CookieConfig) string {
	if c, err := r.Cookie(cfg.Name); err == nil && c.Value != "" {
		return c.Value
	}
	if scheme, tok, ok := strings.Cut(r.Header.Get("Authorization"), " "); ok && strings.EqualFold(scheme, "Bearer") {
		return strings.TrimSpace(tok)
	}
	return ""
}

func SetSessionCookie(w http.ResponseWriter, cfg CookieConfig, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     cfg.Name,
		Value:    token,
		Path:     "/",
		Expires:  expires,
		HttpOnly: true,
		Secure:   cfg.Secure,
		SameSite: http.SameSiteLaxMode,
	})
}

func ClearSessionCookie(w http.ResponseWriter, cfg CookieConfig) {
	http.SetCookie(w, &http.Cookie{
		Name:     cfg.Name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   cfg.Secure,
		SameSite: http.SameSiteLaxMode,
	})
}

func RequireSession(sessions *session.Service, cfg CookieConfig) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token := TokenFromRequest(r, cfg)
			if token == "" {
				RecordError(r.Context(), errMissingToken)
				writeError(w, http.StatusUnauthorized, "authentication required")
				return
			}

			sess, rotatedToken, err := sessions.Authenticate(r.Context(), token)
			if errors.Is(err, session.ErrInvalidSession) {
				RecordError(r.Context(), err)
				ClearSessionCookie(w, cfg)
				writeError(w, http.StatusUnauthorized, "authentication required")
				return
			}
			if err != nil {
				RecordError(r.Context(), err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
			recordUser(r.Context(), sess.UserID.String())

			if rotatedToken != "" {
				SetSessionCookie(w, cfg, rotatedToken, sess.ExpiresAt)
				w.Header().Set("X-Session-Token", rotatedToken)
				token = rotatedToken
			}

			ctx := context.WithValue(r.Context(), authKey{}, Auth{Session: sess, Token: token})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
