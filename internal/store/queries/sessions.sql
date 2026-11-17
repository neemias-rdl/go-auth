-- name: CreateSession :one
INSERT INTO sessions (session_id_hash, user_id, started_at, last_seen_at, rotated_at, expires_at)
VALUES (@session_id_hash, @user_id, @now, @now, @now, @expires_at)
RETURNING *;

-- name: GetSessionForAuth :one
SELECT * FROM sessions
WHERE session_id_hash = @session_id_hash
  AND expires_at > @now
  AND last_seen_at > @idle_cutoff
  AND (
    revoked_at IS NULL
    OR (replaced_by IS NOT NULL AND revoked_at > sqlc.arg(grace_cutoff)::timestamptz)
  )
  AND EXISTS (
    SELECT 1 FROM users u
    WHERE u.id = sessions.user_id
      AND u.deactivated_at IS NULL
  );

-- name: GetSessionForUpdate :one
SELECT * FROM sessions
WHERE session_id_hash = @session_id_hash
FOR UPDATE;

-- name: TouchSession :execrows
UPDATE sessions
SET last_seen_at = @now
WHERE session_id_hash = @session_id_hash
  AND revoked_at IS NULL
  AND last_seen_at < @touch_cutoff;

-- name: RotateSession :one
INSERT INTO sessions (session_id_hash, user_id, started_at, last_seen_at, rotated_at, expires_at)
SELECT sqlc.arg(new_hash)::bytea, old.user_id, old.started_at, sqlc.arg(now)::timestamptz, sqlc.arg(now)::timestamptz, old.expires_at
FROM sessions old
WHERE old.session_id_hash = sqlc.arg(old_hash)::bytea
RETURNING *;

-- name: MarkReplaced :execrows
UPDATE sessions
SET revoked_at = sqlc.arg(now)::timestamptz, replaced_by = @new_hash
WHERE session_id_hash = @old_hash
  AND revoked_at IS NULL;

-- Walks replaced_by both ways; clearing it ends any grace period.
-- name: RevokeSessionChain :execrows
WITH RECURSIVE chain AS (
    SELECT s.session_id_hash, s.replaced_by
    FROM sessions s
    WHERE s.session_id_hash = @session_id_hash
  UNION
    SELECT s.session_id_hash, s.replaced_by
    FROM sessions s
    JOIN chain c
      ON s.replaced_by = c.session_id_hash
      OR s.session_id_hash = c.replaced_by
)
UPDATE sessions
SET revoked_at = COALESCE(sessions.revoked_at, sqlc.arg(now)::timestamptz), replaced_by = NULL
WHERE sessions.session_id_hash IN (SELECT chain.session_id_hash FROM chain);

-- name: RevokeUserSessions :execrows
UPDATE sessions
SET revoked_at = COALESCE(revoked_at, sqlc.arg(now)::timestamptz), replaced_by = NULL
WHERE user_id = @user_id
  AND (revoked_at IS NULL OR replaced_by IS NOT NULL);

-- name: DeleteDeadSessions :execrows
DELETE FROM sessions
WHERE expires_at <= @cutoff
   OR last_seen_at <= @cutoff
   OR revoked_at <= sqlc.arg(cutoff)::timestamptz;
