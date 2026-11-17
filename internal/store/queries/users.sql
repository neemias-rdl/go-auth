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
