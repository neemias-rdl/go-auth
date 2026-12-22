package storetest

import (
	"context"
	"time"

	"go-auth/internal/store/db"
)

func (f *Store) HitRateLimit(_ context.Context, arg db.HitRateLimitParams) (db.HitRateLimitRow, error) {
	row, ok := f.RateLimits[string(arg.Key)]
	if !ok || !row.ExpiresAt.After(arg.Now) {
		row = db.HitRateLimitRow{ExpiresAt: arg.ExpiresAt}
	}
	row.Hits++
	f.RateLimits[string(arg.Key)] = row
	return row, nil
}

func (f *Store) ResetRateLimit(_ context.Context, key []byte) error {
	delete(f.RateLimits, string(key))
	return nil
}

func (f *Store) DeleteExpiredRateLimits(_ context.Context, now time.Time) (int64, error) {
	var n int64
	for key, row := range f.RateLimits {
		if !row.ExpiresAt.After(now) {
			delete(f.RateLimits, key)
			n++
		}
	}
	return n, nil
}
