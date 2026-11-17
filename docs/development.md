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

`internal/app` reads these variables (`LoadConfig`) and wires every service into the server (`New`); `cmd/go-auth` only connects the two to OS signals. Session timeouts and hashing parameters are part of `app.Config` but aren't read from the environment yet.

Before serving, the server applies pending database migrations (see [database.md](database.md#migrations)). It also deletes dead sessions once an hour, and shuts down gracefully on `SIGINT` or `SIGTERM`.

## Logging

Every request is logged once by `middleware.Logging`, using `slog`'s default logger, with the method, path, status, response size, duration and client IP (`client_ip`). Authenticated requests also include `user_id`.

| Status          | Level   |
| --------------- | ------- |
| 5xx             | `ERROR` |
| 401, 403        | `WARN`  |
| Everything else | `INFO`  |

Clients only ever see a generic message such as `internal error`. The actual cause is logged as `err`: handlers and `RequireSession` pass it to `middleware.RecordError(ctx, err)` before writing the response. Failed logins and invalid sessions are logged the same way, at `WARN`, which helps spot credential stuffing. A panic in a handler is recovered, logged at `ERROR` as `panic: …`, and answered with `500`.

`client_ip` is the connection's address unless that address is in `TRUSTED_PROXIES`. In that case `middleware.ClientIP` walks `X-Forwarded-For` from the right, skips trusted proxies, and uses the first address that isn't one. Entries a client adds itself end up further left and are never reached, so they can't fake the IP.

Request bodies, headers, cookies and tokens are never logged.
