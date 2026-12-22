# Authorization

Authorization is permission-based. A permission is a named key, such as `users.read`, and is granted directly to users. There are no roles.

The code lives in `internal/authz` (service) and `pkg/middleware/authz.go` (HTTP middleware). Data is stored in the `permissions` and `user_permissions` tables (see [database.md](database.md#tables)).

## Permission keys

Keys are lowercase, dot-separated segments of letters, digits and underscores, at least two segments, at most 100 characters: `resource.action`, such as `users.read` or `billing.refund`. Wildcards are not supported.

Built-in keys are created on every startup and cannot be deleted:

| Key | Grants |
|---|---|
| `permissions.manage` | All `/admin` endpoints: listing and searching users, creating and deleting permissions, granting and revoking them |

## Protecting a route

`RequirePermission` must run inside `RequireSession`. It allows the request only when the user holds every listed key:

```go
auth := middleware.RequireSession(sessions, cookie)
mux.Handle("GET /reports", auth(middleware.RequirePermission(perms, "reports.read")(reportsHandler)))
```

Without a session it returns `401`; when a permission is missing it returns `403` with `{"error": "forbidden"}` and logs which key was missing.

Permissions are checked against the database on every request rather than cached in the session, so a grant or revocation takes effect on the user's next request, without logging in again.

## Bootstrapping the first admin

Set `BOOTSTRAP_ADMIN_EMAIL` to an account's email. On startup the server grants that account `permissions.manage`. Granting is idempotent, so it is safe to leave set. If the account doesn't exist yet, the server logs a warning and starts anyway: register the account and restart. Removing the variable doesn't revoke the permission; use `DELETE /admin/users/{id}/permissions/permissions.manage`.

## Managing permissions

Admins manage permissions through the `/admin` endpoints (see [api.md](api.md#admin-endpoints)). Deleting a permission also removes every grant of it. Users see their own keys in `GET /auth/me`.
