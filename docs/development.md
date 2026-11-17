# Development

## Tests

```bash
go test ./...
```

The `internal/store` integration tests need a database with the current schema, and they're skipped when `DATABASE_URL` isn't set:

```bash
DATABASE_URL=postgres://user:password@localhost:5432/db?sslmode=disable go test ./internal/store/...
```

## Run

The server reads its settings from the environment; it doesn't load `.env` itself. Export the file first:

```bash
set -a; source .env; set +a; go run ./cmd/go-auth
```

| Variable | Default | Meaning |
|---|---|---|
| `DATABASE_URL` | required | Postgres connection string. |
| `TOKEN_PEPPER` | required | Base64 secret of at least 32 bytes (`openssl rand -base64 32`). |
| `ADDR` | `:8080` | Listen address. |
| `COOKIE_SECURE` | `true` | Sets the `Secure` flag on the session cookie. Use `false` only for local HTTP. |

`internal/app` reads these variables (`LoadConfig`) and wires every service into the server (`New`); `cmd/go-auth` only connects the two to OS signals. Session timeouts and hashing parameters are part of `app.Config` but aren't read from the environment yet.

The server also deletes dead sessions once an hour, and shuts down gracefully on `SIGINT` or `SIGTERM`.
