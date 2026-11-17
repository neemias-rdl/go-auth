package app

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"time"

	"go-auth/internal/hashing"
	"go-auth/internal/session"
	"go-auth/internal/token"
	"go-auth/pkg/middleware"
)

var (
	ErrMissingDatabaseURL = errors.New("app: DATABASE_URL is required")
	ErrInvalidPepper      = errors.New("app: TOKEN_PEPPER must be base64 of at least 32 bytes")
	ErrInvalidCookieFlag  = errors.New("app: COOKIE_SECURE must be a boolean")
	ErrInvalidProxies     = errors.New("app: TRUSTED_PROXIES must be comma-separated IPs or CIDR ranges")
)

type Config struct {
	DatabaseURL     string
	TokenPepper     []byte
	Addr            string
	Cookie          middleware.CookieConfig
	TrustedProxies  []netip.Prefix
	Session         session.Config
	Hashing         hashing.Params
	CleanupInterval time.Duration
	ShutdownTimeout time.Duration
}

var defaultConfig = Config{
	Addr:            ":8080",
	Cookie:          middleware.DefaultCookieConfig,
	Session:         session.DefaultConfig,
	Hashing:         hashing.DefaultParams,
	CleanupInterval: time.Hour,
	ShutdownTimeout: 10 * time.Second,
}

func LoadConfig(getenv func(string) string) (Config, error) {
	cfg := defaultConfig

	cfg.DatabaseURL = getenv("DATABASE_URL")
	if cfg.DatabaseURL == "" {
		return Config{}, ErrMissingDatabaseURL
	}

	pepper, err := token.PepperFromBase64(getenv("TOKEN_PEPPER"))
	if err != nil {
		return Config{}, ErrInvalidPepper
	}
	cfg.TokenPepper = pepper

	if v := getenv("ADDR"); v != "" {
		cfg.Addr = v
	}

	if v := getenv("COOKIE_SECURE"); v != "" {
		secure, err := strconv.ParseBool(v)
		if err != nil {
			return Config{}, fmt.Errorf("%w: %q", ErrInvalidCookieFlag, v)
		}
		cfg.Cookie.Secure = secure
		if !secure {
			cfg.Cookie.Name = middleware.InsecureCookieName
		}
	}

	if v := getenv("TRUSTED_PROXIES"); v != "" {
		proxies, err := middleware.ParseTrustedProxies(v)
		if err != nil {
			return Config{}, fmt.Errorf("%w: %w", ErrInvalidProxies, err)
		}
		cfg.TrustedProxies = proxies
	}

	return cfg, nil
}
