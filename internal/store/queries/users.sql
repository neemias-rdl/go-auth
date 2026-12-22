-- name: CreateUser :one
INSERT INTO users (email, hashed_password)
VALUES ($1, $2)
RETURNING *;

-- name: GetUserByID :one
SELECT * FROM users
WHERE id = $1;

-- name: GetUserByEmail :one
SELECT * FROM users
WHERE lower(email) = lower(sqlc.arg(email));

-- name: UpdateUserPassword :execrows
UPDATE users
SET hashed_password = @hashed_password, updated_at = @now
WHERE id = @id
  AND deactivated_at IS NULL;

-- name: DeactivateUser :execrows
UPDATE users
SET deactivated_at = sqlc.arg(now)::timestamptz, updated_at = sqlc.arg(now)::timestamptz
WHERE id = @id
  AND deactivated_at IS NULL;

-- name: DeleteUser :exec
DELETE FROM users
WHERE id = $1;

-- name: SetVerificationToken :execrows
UPDATE users
SET verification_token_hash = @token_hash,
    verification_expires_at = sqlc.arg(expires_at)::timestamptz,
    updated_at = @now
WHERE id = @id
  AND verified_at IS NULL
  AND deactivated_at IS NULL;

-- name: VerifyUserByTokenHash :execrows
UPDATE users
SET verified_at = sqlc.arg(now)::timestamptz,
    verification_token_hash = NULL,
    verification_expires_at = NULL,
    updated_at = sqlc.arg(now)::timestamptz
WHERE verification_token_hash = @token_hash
  AND verification_expires_at > sqlc.arg(now)::timestamptz
  AND verified_at IS NULL
  AND deactivated_at IS NULL;

-- name: ListUsers :many
SELECT * FROM users
WHERE lower(email) > lower(sqlc.arg(after_email)::text)
ORDER BY lower(email)
LIMIT sqlc.arg(max_rows);

-- name: SearchUsers :many
SELECT * FROM users
WHERE strpos(lower(email), lower(sqlc.arg(query)::text)) > 0
  AND lower(email) > lower(sqlc.arg(after_email)::text)
ORDER BY lower(email)
LIMIT sqlc.arg(max_rows);
