# HTTP API

`pkg/handlers` exposes the account and session services under `/auth`. Request bodies are JSON: send `Content-Type: application/json`, keep the body under 16 KB, and send only the documented fields. Anything else returns `415` or `400`.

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
| `GET /auth/me` | Yes | None | `200`, with the account in `data` |
| `POST /auth/password` | Yes | `{"current_password", "new_password"}` | `200` with a new session, like login |
| `POST /auth/logout` | Yes | None | `204`, and clears the cookie |
| `POST /auth/logout-all` | Yes | None | `204`, ends every session of the user, and clears the cookie |
| `POST /auth/deactivate` | Yes | `{"password"}` | `204`, deactivates the account, ends its sessions, and clears the cookie |

An account is returned as `{"id", "email", "verified", "created_at"}`. Registering doesn't log you in, and login is refused with `403` until the email is verified. Registering sends an email whose link points at `GET /auth/verify`; opening it verifies the account, and the user can then call `/auth/login`. Each link works once and expires after `VERIFICATION_TTL`. `POST /auth/verify/resend` sends a fresh link and invalidates the previous one.

Changing the password ends every session, including the current one, so the response carries a fresh session for the caller. Other devices have to log in again. Deactivation asks for the password again, so a stolen session alone can't deactivate an account.

## Status codes

| Status | Meaning |
|---|---|
| `400` | Invalid email, invalid password, a malformed body, or an invalid, expired or used verification link |
| `401` | Missing, invalid or expired session, or wrong credentials |
| `403` | The account is deactivated or its email isn't verified (both only after the correct password) |
| `404` | The account no longer exists |
| `405` | Wrong HTTP method for the path |
| `409` | The email is already registered |
| `415` | The body isn't `application/json` |
| `500` | An unexpected server error |

## Cross-origin requests

Browser clients on another origin must be listed in `CORS_ALLOWED_ORIGINS` (see [development.md](development.md#run)). For a listed origin, responses carry `Access-Control-Allow-Origin: <origin>` and `Access-Control-Allow-Credentials: true`, so `fetch(..., {credentials: "include"})` sends and receives the session cookie, and `Access-Control-Expose-Headers: X-Session-Token` lets scripts read rotated tokens. Preflight `OPTIONS` requests get `204` with `GET, POST` methods, `Content-Type, Authorization` headers and a 10-minute `Max-Age`; preflights from other origins get `403`. Other requests from unlisted origins still run but get no CORS headers, so the browser hides the response.

The cookie is `SameSite=Lax`, so cross-origin cookie auth only works between origins on the same site, such as `app.example.com` and `auth.example.com`. A client on a different site must use the bearer header.

## Session transport

Authenticated endpoints accept the session token in either of two ways:

- **Cookie (browsers):** login sets an `HttpOnly`, `SameSite=Lax` cookie named `__Host-session` (plain `session` when `COOKIE_SECURE=false`, since browsers reject `__Host-` cookies without `Secure`), with `Path=/`, expiring at the session's absolute deadline. It's `Secure` unless `COOKIE_SECURE=false`.
- **Bearer header (API clients):** `Authorization: Bearer <token>`, using the session cookie value from the login response's `Set-Cookie` header. The token is never in a response body.

If both are sent, the cookie wins.

When a request rotates the session, the response updates the cookie and also returns the new token in an `X-Session-Token` header. Bearer clients must switch to it. The previous token keeps working for `RotationGrace` (30 seconds), so requests already in flight don't fail. An invalid session returns `401` and clears the cookie.
