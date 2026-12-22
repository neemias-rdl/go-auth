package app

import (
	"cmp"
	"errors"
	"fmt"
	netmail "net/mail"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"go-auth/internal/account"
	"go-auth/internal/hashing"
	"go-auth/internal/mail"
	"go-auth/internal/ratelimit"
	"go-auth/internal/session"
	"go-auth/internal/token"
	"go-auth/pkg/middleware"
)

var (
	ErrMissingDatabaseURL   = errors.New("app: DATABASE_URL is required")
	ErrInvalidPepper        = errors.New("app: TOKEN_PEPPER must be base64 of at least 32 bytes")
	ErrInvalidCookieFlag    = errors.New("app: COOKIE_SECURE must be a boolean")
	ErrInvalidProxies       = errors.New("app: TRUSTED_PROXIES must be comma-separated IPs or CIDR ranges")
	ErrInvalidBaseURL       = errors.New("app: APP_BASE_URL must be an absolute http(s) URL without query or fragment")
	ErrMissingSMTPFrom      = errors.New("app: SMTP_FROM is required when SMTP_HOST is set")
	ErrInvalidSMTPFrom      = errors.New("app: SMTP_FROM must be a valid email address")
	ErrInvalidSMTPPort      = errors.New("app: SMTP_PORT must be a port number")
	ErrInvalidSMTPTLSFlag   = errors.New("app: SMTP_REQUIRE_TLS must be a boolean")
	ErrInvalidVerifyTTL     = errors.New("app: VERIFICATION_TTL must be a positive duration")
	ErrInvalidAdminEmail    = errors.New("app: BOOTSTRAP_ADMIN_EMAIL must be a valid email address")
	ErrInvalidRateLimitFlag = errors.New("app: RATE_LIMIT_ENABLED must be a boolean")
	ErrInvalidCORSOrigins   = errors.New("app: CORS_ALLOWED_ORIGINS must be comma-separated http(s) origins without path, query, fragment or credentials")
)

type Config struct {
	DatabaseURL         string
	TokenPepper         []byte
	Addr                string
	Cookie              middleware.CookieConfig
	TrustedProxies      []netip.Prefix
	Session             session.Config
	Hashing             hashing.Params
	RateLimit           ratelimit.Config
	CleanupInterval     time.Duration
	ShutdownTimeout     time.Duration
	BaseURL             *url.URL
	SMTP                mail.SMTPConfig
	VerificationTTL     time.Duration
	CORSAllowedOrigins  []string
	BootstrapAdminEmail string
}

func (c Config) SMTPEnabled() bool {
	return c.SMTP.Host != ""
}

var defaultConfig = Config{
	Addr:            ":8080",
	Cookie:          middleware.DefaultCookieConfig,
	Session:         session.DefaultConfig,
	Hashing:         hashing.DefaultParams,
	RateLimit:       ratelimit.DefaultConfig,
	CleanupInterval: time.Hour,
	ShutdownTimeout: 10 * time.Second,
	SMTP:            mail.SMTPConfig{Port: "587", RequireTLS: true},
	VerificationTTL: 24 * time.Hour,
}

const defaultBaseURL = "http://localhost:8080"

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

	if v := getenv("RATE_LIMIT_ENABLED"); v != "" {
		enabled, err := strconv.ParseBool(v)
		if err != nil {
			return Config{}, fmt.Errorf("%w: %q", ErrInvalidRateLimitFlag, v)
		}
		cfg.RateLimit.Enabled = enabled
	}

	baseURL, err := parseBaseURL(cmp.Or(getenv("APP_BASE_URL"), defaultBaseURL))
	if err != nil {
		return Config{}, err
	}
	cfg.BaseURL = baseURL

	if v := getenv("VERIFICATION_TTL"); v != "" {
		ttl, err := time.ParseDuration(v)
		if err != nil || ttl <= 0 {
			return Config{}, fmt.Errorf("%w: %q", ErrInvalidVerifyTTL, v)
		}
		cfg.VerificationTTL = ttl
	}

	if err := loadSMTP(&cfg.SMTP, getenv); err != nil {
		return Config{}, err
	}

	origins, err := parseCORSOrigins(getenv("CORS_ALLOWED_ORIGINS"))
	if err != nil {
		return Config{}, err
	}
	cfg.CORSAllowedOrigins = origins

	if v := getenv("BOOTSTRAP_ADMIN_EMAIL"); v != "" {
		email, err := account.NormalizeEmail(v)
		if err != nil {
			return Config{}, fmt.Errorf("%w: %q", ErrInvalidAdminEmail, v)
		}
		cfg.BootstrapAdminEmail = email
	}

	return cfg, nil
}

func parseBaseURL(v string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(v, "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%w: %q", ErrInvalidBaseURL, v)
	}
	return u, nil
}

func parseCORSOrigins(v string) ([]string, error) {
	var origins []string

	for raw := range strings.SplitSeq(v, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		origin, err := parseOrigin(raw)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(origins, origin) {
			origins = append(origins, origin)
		}
	}
	return origins, nil
}

func parseOrigin(raw string) (string, error) {
	trimmed := strings.TrimSuffix(raw, "/")
	u, err := url.Parse(trimmed)

	if err != nil {
		return "", fmt.Errorf("%w: %q", ErrInvalidCORSOrigins, raw)
	}

	origin := u.Scheme + "://" + u.Host
	validScheme := u.Scheme == "http" || u.Scheme == "https"
	validHost := u.Host != "" && u.Hostname() != "*"
	if !validScheme || !validHost || !strings.EqualFold(origin, trimmed) {
		return "", fmt.Errorf("%w: %q", ErrInvalidCORSOrigins, raw)
	}

	return strings.ToLower(origin), nil
}

func loadSMTP(smtp *mail.SMTPConfig, getenv func(string) string) error {
	smtp.Host = getenv("SMTP_HOST")
	smtp.User = getenv("SMTP_USER")
	smtp.Password = getenv("SMTP_PASSWORD")

	if v := getenv("SMTP_PORT"); v != "" {
		if n, err := strconv.Atoi(v); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("%w: %q", ErrInvalidSMTPPort, v)
		}
		smtp.Port = v
	}

	if v := getenv("SMTP_REQUIRE_TLS"); v != "" {
		require, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("%w: %q", ErrInvalidSMTPTLSFlag, v)
		}
		smtp.RequireTLS = require
	}

	if v := getenv("SMTP_FROM"); v != "" {
		from, err := netmail.ParseAddress(v)
		if err != nil {
			return fmt.Errorf("%w: %q", ErrInvalidSMTPFrom, v)
		}
		smtp.From = *from
	} else if smtp.Host != "" {
		return ErrMissingSMTPFrom
	}
	return nil
}
