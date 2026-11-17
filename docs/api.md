# HTTP API

`pkg/handlers` exposes the account and session services under `/auth`. Request bodies are JSON: send `Content-Type: application/json`, keep the body under 16 KB, and send only the documented fields. Anything else returns `415` or `400`.

Every JSON response uses the same envelope: successful responses put their payload in `data`, and errors put a message in `error`.

```json
{"data": {"id": "…", "email": "alice@example.com", "created_at": "…"}}
{"error": "invalid credentials"}
```

`204` responses have no body.

## Endpoints

| Method and path | Auth | Body | Success |
|---|---|---|---|
| `GET /healthz` | No | None | `200`, with `{"status": "ok"}` in `data`, when the database answers within 2 seconds; `503` otherwise |
| `POST /auth/register` | No | `{"email", "password"}` | `201`, with the account in `data` |
| `POST /auth/login` | No | `{"email", "password"}` | `200`, with `{"account", "expires_at"}` in `data`, and sets the session cookie |
| `GET /auth/me` | Yes | None | `200`, with the account in `data` |
| `POST /auth/password` | Yes | `{"current_password", "new_password"}` | `200` with a new session, like login |
| `POST /auth/logout` | Yes | None | `204`, and clears the cookie |
| `POST /auth/logout-all` | Yes | None | `204`, ends every session of the user, and clears the cookie |
| `POST /auth/deactivate` | Yes | `{"password"}` | `204`, deactivates the account, ends its sessions, and clears the cookie |

An account is returned as `{"id", "email", "created_at"}`. Registering doesn't log you in; call `/auth/login` afterwards.

Changing the password ends every session, including the current one, so the response carries a fresh session for the caller. Other devices have to log in again. Deactivation asks for the password again, so a stolen session alone can't deactivate an account.

## Status codes

| Status | Meaning |
|---|---|
| `400` | Invalid email, invalid password, or a malformed body |
| `401` | Missing, invalid or expired session, or wrong credentials |
| `403` | The account is deactivated (only after the correct password) |
| `404` | The account no longer exists |
| `405` | Wrong HTTP method for the path |
| `409` | The email is already registered |
| `415` | The body isn't `application/json` |
| `500` | An unexpected server error |

## Session transport

Authenticated endpoints accept the session token in either of two ways:

- **Cookie (browsers):** login sets an `HttpOnly`, `SameSite=Lax` cookie named `__Host-session` (plain `session` when `COOKIE_SECURE=false`, since browsers reject `__Host-` cookies without `Secure`), with `Path=/`, expiring at the session's absolute deadline. It's `Secure` unless `COOKIE_SECURE=false`.
- **Bearer header (API clients):** `Authorization: Bearer <token>`, using the session cookie value from the login response's `Set-Cookie` header. The token is never in a response body.

If both are sent, the cookie wins.

When a request rotates the session, the response updates the cookie and also returns the new token in an `X-Session-Token` header. Bearer clients must switch to it. The previous token keeps working for `RotationGrace` (30 seconds), so requests already in flight don't fail. An invalid session returns `401` and clears the cookie.

## Not covered yet

- Rate limiting on `/auth/login` and `/auth/register`.
- CSRF tokens. `SameSite=Lax` stops other sites from sending the cookie with cross-site `POST` requests, and requiring `application/json` blocks plain HTML form posts. That's enough for same-site browser clients.
- CORS headers for browser clients on another origin.
