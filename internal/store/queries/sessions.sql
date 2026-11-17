-- name: CreateSession :one
INSERT INTO sessions (session_id_hash, user_id, expires_at)
VALUES ($1, $2, $3)
RETURNING *;

-- name: GetActiveSession :one
SELECT * FROM sessions
WHERE session_id_hash = $1
  AND revoked_at IS NULL
  AND expires_at > now();

-- name: TouchSession :exec
UPDATE sessions
SET last_seen_at = now()
WHERE session_id_hash = $1
  AND revoked_at IS NULL;

-- name: RevokeSession :exec
UPDATE sessions
SET revoked_at = now()
WHERE session_id_hash = $1
  AND revoked_at IS NULL;

-- name: RevokeUserSessions :exec
UPDATE sessions
SET revoked_at = now()
WHERE user_id = $1
  AND revoked_at IS NULL;

-- name: DeleteExpiredSessions :execrows
DELETE FROM sessions
WHERE expires_at <= now();
