# HTTP API

`pkg/handlers` exposes the account and session services under `/auth`, and user listing and permission management under `/admin`. Request bodies are JSON: send `Content-Type: application/json`, keep the body under 16 KB, and send only the documented fields. Anything else returns `415` or `400`.

Every JSON response uses the same envelope: successful responses put their payload in `data`, and errors put a message in `error`.

```json
{"data": {"id": "…", "email": "alice@example.com", "verified": false, "created_at": "…"}}
{"error": "invalid credentials"}
```

`204` responses have no body.

## Endpoints

| Method and path | Auth | Body | Success |
|---|---|---|---|
| `GET /healthz` | No | None | `200`, with `{"status": "ok"}` in `data`, when the database answers within 2 seconds; `503` otherwise |
| `POST /auth/register` | No | `{"email", "password"}` | `201`, with the account in `data` |
| `POST /auth/login` | No | `{"email", "password"}` | `200`, with `{"account", "expires_at"}` in `data`, and sets the session cookie |
| `GET /auth/verify?token=…` | No | None | `200`, with `{"verified": true}` in `data` |
| `POST /auth/verify/resend` | No | `{"email"}` | `202` with no body, whether or not the account exists or needs verifying |
| `GET /auth/me` | Yes | None | `200`, with the account and its `permissions` (sorted keys) in `data` |
| `POST /auth/password` | Yes | `{"current_password", "new_password"}` | `200` with a new session, like login |
| `POST /auth/logout` | Yes | None | `204`, and clears the cookie |
| `POST /auth/logout-all` | Yes | None | `204`, ends every session of the user, and clears the cookie |
| `POST /auth/deactivate` | Yes | `{"password"}` | `204`, deactivates the account, ends its sessions, and clears the cookie |

An account is returned as `{"id", "email", "verified", "created_at"}`. Registering doesn't log you in, and login is refused with `403` until the email is verified. Registering sends an email whose link points at `GET /auth/verify`; opening it verifies the account, and the user can then call `/auth/login`. Each link works once and expires after `VERIFICATION_TTL`. `POST /auth/verify/resend` sends a fresh link and invalidates the previous one.

Changing the password ends every session, including the current one, so the response carries a fresh session for the caller. Other devices have to log in again. Deactivation asks for the password again, so a stolen session alone can't deactivate an account.

## Admin endpoints

These need a session whose user holds `permissions.manage` (see [authorization.md](authorization.md)); otherwise they return `401` or `403`.

| Method and path | Body | Success |
|---|---|---|
| `GET /admin/permissions` | None | `200`, with `{"permissions": [keys]}` in `data` |
| `POST /admin/permissions` | `{"key"}` | `201`, with `{"key"}` in `data` |
| `DELETE /admin/permissions/{key}` | None | `204`, and removes every grant of it. Built-in keys return `409` |
| `GET /admin/users?q=…&limit=…&after=…` | None | `200`, with `{"users": [users], "next"}` in `data` |
| `GET /admin/users/{id}/permissions` | None | `200`, with `{"permissions": [keys]}` in `data` |
| `PUT /admin/users/{id}/permissions/{key}` | None | `204`. Granting a held permission is a no-op |
| `DELETE /admin/users/{id}/permissions/{key}` | None | `204`. Revoking a permission the user doesn't hold is a no-op |

`GET /admin/users` returns users ordered by email, including unverified and deactivated ones, each as an account plus `deactivated_at` (`null` when active). All parameters are optional: `q` keeps only emails containing it, ignoring case; `limit` defaults to 50 and is capped at 100. To get the next page, repeat the request with `after` set to `next` (URL-encoded), which is empty on the last page. A blank `q`, or a `limit` that isn't a positive integer, returns `400`.

An unknown user or permission returns `404`, a malformed user ID or key `400`, and creating an existing key `409`.

## Status codes

| Status | Meaning |
|---|---|
| `400` | Invalid email, invalid password, a malformed body, invalid query parameters, or an invalid, expired or used verification link |
| `401` | Missing, invalid or expired session, or wrong credentials |
| `403` | The account is deactivated or its email isn't verified (both only after the correct password), or the user lacks a required permission |
| `404` | The account, user or permission doesn't exist |
| `405` | Wrong HTTP method for the path |
| `409` | The email is already registered, the permission already exists, or a built-in permission can't be deleted |
| `415` | The body isn't `application/json` |
| `429` | Too many attempts; retry after the number of seconds in `Retry-After` |
| `500` | An unexpected server error |

## Rate limits

Attempts are counted in fixed windows shared by every app instance. Over the limit, the response is `429` with `{"error": "too many requests"}` and a `Retry-After` header in seconds.

| Endpoint | Counted per | Limit |
|---|---|---|
| `POST /auth/login` | IP | 50 per 15 minutes |
| | IP and email | 10 per 15 minutes, cleared by a successful login |
| | email | 100 per hour |
| `POST /auth/register` | IP | 10 per hour |
| `POST /auth/verify/resend` | IP | 10 per hour |
| | email | 3 per hour |
| `GET /auth/verify` | IP | 30 per 15 minutes |
| `POST /auth/password` and `POST /auth/deactivate`, together | user | 10 per 15 minutes |

Successful requests count too. IPv6 addresses are counted per `/64` network. Unknown emails are counted like registered ones, so a `429` doesn't reveal whether an account exists. Other endpoints aren't limited. See [accounts.md](accounts.md#rate-limiting) for how it works.

## Cross-origin requests

Browser clients on another origin must be listed in `CORS_ALLOWED_ORIGINS` (see [development.md](development.md#run)). For a listed origin, responses carry `Access-Control-Allow-Origin: <origin>` and `Access-Control-Allow-Credentials: true`, so `fetch(..., {credentials: "include"})` sends and receives the session cookie, and `Access-Control-Expose-Headers: X-Session-Token, Retry-After` lets scripts read rotated tokens and rate limit delays. Preflight `OPTIONS` requests get `204` with `GET, POST, PUT, DELETE` methods, `Content-Type, Authorization` headers and a 10-minute `Max-Age`; preflights from other origins get `403`. Other requests from unlisted origins still run but get no CORS headers, so the browser hides the response.

The cookie is `SameSite=Lax`, so cross-origin cookie auth only works between origins on the same site, such as `app.example.com` and `auth.example.com`. A client on a different site must use the bearer header.

## Session transport

Authenticated endpoints accept the session token in either of two ways:

- **Cookie (browsers):** login sets an `HttpOnly`, `SameSite=Lax` cookie named `__Host-session` (plain `session` when `COOKIE_SECURE=false`, since browsers reject `__Host-` cookies without `Secure`), with `Path=/`, expiring at the session's absolute deadline. It's `Secure` unless `COOKIE_SECURE=false`.
- **Bearer header (API clients):** `Authorization: Bearer <token>`, using the session cookie value from the login response's `Set-Cookie` header. The token is never in a response body.

If both are sent, the cookie wins.

When a request rotates the session, the response updates the cookie and also returns the new token in an `X-Session-Token` header. Bearer clients must switch to it. The previous token keeps working for `RotationGrace` (30 seconds), so requests already in flight don't fail. An invalid session returns `401` and clears the cookie.
