package handlers

import (
	"errors"
	"math"
	"net/http"
	"net/netip"
	"strconv"

	"go-auth/internal/ratelimit"
	"go-auth/pkg/middleware"
)

const ipv6PrefixLen = 64

func (h *Handler) clientKey(r *http.Request) string {
	addr := middleware.ClientIP(r, h.trustedProxies)
	if !addr.Is6() {
		return addr.String()
	}
	return netip.PrefixFrom(addr.WithZone(""), ipv6PrefixLen).Masked().String()
}

func (h *Handler) allow(w http.ResponseWriter, r *http.Request, rule ratelimit.Rule, subject ...string) bool {
	err := h.limiter.Hit(r.Context(), rule, subject...)
	if err == nil {
		return true
	}
	limited, ok := errors.AsType[*ratelimit.LimitedError](err)
	if !ok {
		internalError(w, r, err)
		return false
	}
	middleware.RecordError(r.Context(), err)
	seconds := max(1, int(math.Ceil(limited.RetryAfter.Seconds())))
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	writeError(w, http.StatusTooManyRequests, "too many requests")
	return false
}
