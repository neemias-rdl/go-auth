# Development

## Tests

```bash
go test ./...
```

The `internal/store` integration tests run against Postgres (the migration test uses its own throwaway schema), and they're skipped when `DATABASE_URL` isn't set:

```bash
DATABASE_URL=postgres://user:password@localhost:5432/db?sslmode=disable go test ./internal/store/...
```

## Run

At startup the server loads `.env` from the working directory if it exists. Variables already set in the environment take precedence, so production can skip the file entirely and set real variables instead.

```bash
go run ./cmd/go-auth
```

| Variable          | Default  | Meaning                                                                                                                                                                                 |
| ----------------- | -------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `DATABASE_URL`    | required | Postgres connection string.                                                                                                                                                             |
| `TOKEN_PEPPER`    | required | Base64 secret of at least 32 bytes (`openssl rand -base64 32`).                                                                                                                         |
| `ADDR`            | `:8080`  | Listen address.                                                                                                                                                                         |
| `COOKIE_SECURE`   | `true`   | Sets the `Secure` flag on the session cookie. Use `false` only for local HTTP; it also drops the `__Host-` cookie prefix.                                                               |
| `TRUSTED_PROXIES` | none     | Comma-separated IPs or CIDR ranges of reverse proxies in front of the app, such as `172.18.0.0/16`. Only requests from these addresses may set the client IP through `X-Forwarded-For`. |
| `APP_BASE_URL`     | `http://localhost:8080` | Public `http(s)` URL that verification links start with. No query, fragment or credentials; a trailing `/` is dropped. |
| `CORS_ALLOWED_ORIGINS` | none | Comma-separated origins, such as `https://app.example.com,http://localhost:5173`, allowed to make credentialed cross-origin requests. Each must be `http(s)://host[:port]` with no path, query, fragment or credentials; `*` is rejected. Matching is case-insensitive and duplicates are dropped. Empty means same-origin only. |
| `RATE_LIMIT_ENABLED` | `true` | Limits login, registration, verification and password attempts (see [api.md](api.md#rate-limits)). `false` logs a warning at startup; use it only in development. |
| `BOOTSTRAP_ADMIN_EMAIL` | none | Email of an account to grant `permissions.manage` on startup. Logs a warning if the account doesn't exist yet. See [authorization.md](authorization.md#bootstrapping-the-first-admin). |
| `VERIFICATION_TTL` | `24h`    | How long a verification link stays valid, as a Go duration.                                                                                                                             |
| `SMTP_HOST`        | none     | SMTP server. When empty, emails are logged instead of sent.                                                                                                                             |
| `SMTP_PORT`        | `587`    | SMTP port.                                                                                                                                                                              |
| `SMTP_USER`, `SMTP_PASSWORD` | none | SMTP login. Skipped when `SMTP_USER` is empty.                                                                                                                                  |
| `SMTP_FROM`        | none     | Sender, such as `Go Auth <no-reply@example.com>`. Required when `SMTP_HOST` is set.                                                                                                     |
| `SMTP_REQUIRE_TLS` | `true`   | Refuse to send when the server doesn't offer STARTTLS. Set `false` only for local servers such as Mailpit.                                                                              |

`internal/app` reads these variables (`LoadConfig`) and wires every service into the server (`New`); `cmd/go-auth` only connects the two to OS signals. Session timeouts and hashing parameters are part of `app.Config` but aren't read from the environment yet.

Before serving, the server applies pending database migrations (see [database.md](database.md#migrations)). It also deletes dead sessions and expired rate limit counters once an hour, and shuts down gracefully on `SIGINT` or `SIGTERM`.

## Email

`internal/mail` defines `Mailer` (`Send(ctx, to, subject, body)`) with two implementations, and `app.New` picks one at startup:

- **`LogMailer`**, when `SMTP_HOST` is empty: logs each email as `email (not sent)` with its full body, so you can copy the verification link from the output. Startup warns that emails aren't sent. Use it only in development, since the body contains the token.
- **`SMTPMailer`** otherwise: connects to `SMTP_HOST:SMTP_PORT`, upgrades with STARTTLS (TLS 1.2 or newer, certificate checked against `SMTP_HOST`), logs in with PLAIN auth when `SMTP_USER` is set, and sends a plain-text UTF-8 message. With `SMTP_REQUIRE_TLS=true` it fails with `ErrTLSUnavailable` before sending anything if the server doesn't offer STARTTLS. Port 465 (implicit TLS) isn't supported.

Both reject recipients that aren't valid addresses and subjects with line breaks, so headers can't be injected. To send real email locally, run Mailpit (see [deployment.md](deployment.md#email)).

## Logging

Every request is logged once by `middleware.Logging`, using `slog`'s default logger, with the method, path, status, response size, duration and client IP (`client_ip`). Authenticated requests also include `user_id`.

| Status          | Level   |
| --------------- | ------- |
| 5xx             | `ERROR` |
| 401, 403, 429   | `WARN`  |
| Everything else | `INFO`  |

Clients only ever see a generic message such as `internal error`. The actual cause is logged as `err`: handlers and `RequireSession` pass it to `middleware.RecordError(ctx, err)` before writing the response. Failed logins, invalid sessions and exceeded rate limits are logged the same way, at `WARN`, which helps spot credential stuffing. A panic in a handler is recovered, logged at `ERROR` as `panic: …`, and answered with `500`.

`client_ip` is the connection's address unless that address is in `TRUSTED_PROXIES`. In that case `middleware.ClientIP` walks `X-Forwarded-For` from the right, skips trusted proxies, and uses the first address that isn't one. Entries a client adds itself end up further left and are never reached, so they can't fake the IP.

Request bodies, headers, cookies and tokens are never logged.
