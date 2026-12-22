-- Counts one hit, starting a new window if the previous one has expired.
-- name: HitRateLimit :one
INSERT INTO rate_limits (key, hits, expires_at)
VALUES (@key, 1, sqlc.arg(expires_at)::timestamptz)
ON CONFLICT (key) DO UPDATE
SET hits = CASE
        WHEN rate_limits.expires_at <= sqlc.arg(now)::timestamptz THEN 1
        ELSE rate_limits.hits + 1
    END,
    expires_at = CASE
        WHEN rate_limits.expires_at <= sqlc.arg(now)::timestamptz THEN EXCLUDED.expires_at
        ELSE rate_limits.expires_at
    END
RETURNING hits, expires_at;

-- name: ResetRateLimit :exec
DELETE FROM rate_limits
WHERE key = @key;

-- name: DeleteExpiredRateLimits :execrows
DELETE FROM rate_limits
WHERE expires_at <= sqlc.arg(now)::timestamptz;
