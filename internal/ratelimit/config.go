package ratelimit

import (
	"errors"
	"fmt"
	"math"
	"time"
)

var ErrInvalidConfig = errors.New("ratelimit: every rule needs a unique name, a positive limit and a positive window")

type Rule struct {
	Name   string
	Limit  int
	Window time.Duration
}

type Config struct {
	Enabled      bool
	LoginIP      Rule
	LoginIPEmail Rule
	LoginEmail   Rule
	RegisterIP   Rule
	ResendIP     Rule
	ResendEmail  Rule
	VerifyIP     Rule
	PasswordUser Rule
}

var DefaultConfig = Config{
	Enabled:      true,
	LoginIP:      Rule{Name: "login_ip", Limit: 50, Window: 15 * time.Minute},
	LoginIPEmail: Rule{Name: "login_ip_email", Limit: 10, Window: 15 * time.Minute},
	LoginEmail:   Rule{Name: "login_email", Limit: 100, Window: time.Hour},
	RegisterIP:   Rule{Name: "register_ip", Limit: 10, Window: time.Hour},
	ResendIP:     Rule{Name: "resend_ip", Limit: 10, Window: time.Hour},
	ResendEmail:  Rule{Name: "resend_email", Limit: 3, Window: time.Hour},
	VerifyIP:     Rule{Name: "verify_ip", Limit: 30, Window: 15 * time.Minute},
	PasswordUser: Rule{Name: "password_user", Limit: 10, Window: 15 * time.Minute},
}

func (c Config) Validate() error {
	seen := make(map[string]struct{})
	for _, r := range []Rule{
		c.LoginIP, c.LoginIPEmail, c.LoginEmail, c.RegisterIP,
		c.ResendIP, c.ResendEmail, c.VerifyIP, c.PasswordUser,
	} {
		_, duplicate := seen[r.Name]
		if r.Name == "" || duplicate || r.Limit <= 0 || r.Limit >= math.MaxInt32 || r.Window <= 0 {
			return fmt.Errorf("%w: %+v", ErrInvalidConfig, r)
		}
		seen[r.Name] = struct{}{}
	}
	return nil
}
