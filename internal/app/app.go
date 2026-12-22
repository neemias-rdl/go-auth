package app

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"go-auth/internal/account"
	"go-auth/internal/authz"
	"go-auth/internal/hashing"
	"go-auth/internal/mail"
	"go-auth/internal/ratelimit"
	"go-auth/internal/session"
	"go-auth/internal/store"
	"go-auth/internal/token"
	"go-auth/pkg/handlers"
	"go-auth/pkg/middleware"
)

type App struct {
	cfg      Config
	store    *store.Store
	Accounts *account.Service
	Sessions *session.Service
	Authz    *authz.Service
	limiter  *ratelimit.Service
	Handler  http.Handler
}

func New(ctx context.Context, cfg Config) (*App, error) {
	tokens, err := token.New(cfg.TokenPepper)
	if err != nil {
		return nil, err
	}
	mailer, err := newMailer(cfg)
	if err != nil {
		return nil, err
	}
	hasher, err := hashing.New(cfg.Hashing)
	if err != nil {
		return nil, err
	}

	st, err := store.New(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, err
	}
	if _, err := st.Migrate(ctx); err != nil {
		st.Close()
		return nil, err
	}

	sessions, err := session.New(st, tokens, cfg.Session, nil)
	if err != nil {
		st.Close()
		return nil, err
	}
	accounts, err := account.New(st, hasher, account.Verification{
		Tokens:  tokens,
		Mailer:  mailer,
		BaseURL: cfg.BaseURL,
		TTL:     cfg.VerificationTTL,
	}, nil)
	if err != nil {
		st.Close()
		return nil, err
	}

	perms, err := authz.New(st)
	if err != nil {
		st.Close()
		return nil, err
	}
	if err := bootstrapAuthz(ctx, perms, cfg.BootstrapAdminEmail); err != nil {
		st.Close()
		return nil, err
	}

	limiter, err := ratelimit.New(st, tokens, cfg.RateLimit, nil)
	if err != nil {
		st.Close()
		return nil, err
	}
	if !cfg.RateLimit.Enabled {
		slog.Warn("RATE_LIMIT_ENABLED is false: login and email endpoints are not rate limited")
	}

	var handler http.Handler = handlers.New(accounts, sessions, perms, limiter, st, cfg.Cookie, cfg.TrustedProxies).Routes()
	handler = middleware.CORS(cfg.CORSAllowedOrigins)(handler)
	handler = middleware.Logging(slog.Default(), cfg.TrustedProxies)(handler)

	return &App{
		cfg:      cfg,
		store:    st,
		Accounts: accounts,
		Sessions: sessions,
		Authz:    perms,
		limiter:  limiter,
		Handler:  handler,
	}, nil
}

// A missing admin account only warns, so the server can start before the admin has registered.
func bootstrapAuthz(ctx context.Context, perms *authz.Service, adminEmail string) error {
	if err := perms.Seed(ctx); err != nil {
		return err
	}
	if adminEmail == "" {
		return nil
	}
	err := perms.GrantByEmail(ctx, adminEmail, authz.PermManage)
	if errors.Is(err, authz.ErrUserNotFound) {
		slog.Warn("BOOTSTRAP_ADMIN_EMAIL account not found: register it and restart to grant admin", "email", adminEmail)
		return nil
	}
	if err != nil {
		return err
	}
	slog.Info("bootstrap admin granted", "email", adminEmail, "permission", authz.PermManage)
	return nil
}

func newMailer(cfg Config) (mail.Mailer, error) {
	if !cfg.SMTPEnabled() {
		slog.Warn("SMTP_HOST not set: emails will be logged, not sent")
		return mail.NewLog(slog.Default(), cfg.SMTP.From), nil
	}
	return mail.NewSMTP(cfg.SMTP)
}

func (a *App) Close() {
	a.store.Close()
}

func (a *App) Run(ctx context.Context) error {
	srv := &http.Server{
		Addr:              a.cfg.Addr,
		Handler:           a.Handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go a.cleanupLoop(ctx)

	errCh := make(chan error, 1)
	go func() {
		slog.Info("listening", "addr", a.cfg.Addr)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), a.cfg.ShutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return err
	}
	if err := <-errCh; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (a *App) cleanupLoop(ctx context.Context) {
	ticker := time.NewTicker(a.cfg.CleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runCleanup(ctx, "session cleanup", a.Sessions.Cleanup)
			runCleanup(ctx, "rate limit cleanup", a.limiter.Cleanup)
		}
	}
}

func runCleanup(ctx context.Context, name string, cleanup func(context.Context) (int64, error)) {
	n, err := cleanup(ctx)
	if err != nil {
		slog.Warn(name+" failed", "err", err)
		return
	}
	slog.Info(name, "deleted", n)
}
