-- name: CreatePermission :one
INSERT INTO permissions (key)
VALUES ($1)
RETURNING *;

-- name: GetPermissionByKey :one
SELECT * FROM permissions
WHERE key = $1;

-- name: ListPermissions :many
SELECT * FROM permissions
ORDER BY key;

-- name: DeletePermission :exec
DELETE FROM permissions
WHERE id = $1;

-- name: GrantPermission :exec
INSERT INTO user_permissions (user_id, permission_id)
VALUES ($1, $2)
ON CONFLICT DO NOTHING;

-- name: RevokePermission :exec
DELETE FROM user_permissions
WHERE user_id = $1 AND permission_id = $2;

-- name: ListUserPermissionKeys :many
SELECT p.key
FROM permissions p
JOIN user_permissions up ON up.permission_id = p.id
WHERE up.user_id = $1
ORDER BY p.key;

-- name: UserHasPermission :one
SELECT EXISTS (
    SELECT 1
    FROM user_permissions up
    JOIN permissions p ON p.id = up.permission_id
    WHERE up.user_id = sqlc.arg(user_id) AND p.key = sqlc.arg(key)
);
