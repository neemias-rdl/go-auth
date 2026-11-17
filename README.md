# go-auth

Go authentication middleware and client.

## Structure

```
cmd/
  go-auth/main.go     # Entry point
pkg/                  # Public, importable packages
  handlers/           # HTTP handlers (sign-up, login, logout, refresh)
  middleware/         # HTTP middleware to protect routes
internal/             # Private application code
  store/              # Database connection and table setup
    schema.sql        #   Postgres schema (source of truth for sqlc)
    queries/          #   sqlc query files
    db/               #   sqlc-generated code (do not edit)
    store.go          #   Pool, Close, WithTx
  token/              # Token creation and validation (e.g. JWT)
  hashing/            # Password hashing and verification
  session/            # Session models and services
  account/            # Account (user) models and services
```

## Database

Copy the example env file first (`.env` is git-ignored):

```bash
cp .env.example .env
```

Postgres 17 runs via Docker Compose. On first start of an empty volume, the container applies `internal/store/schema.sql` automatically.

```bash
docker compose up -d --wait
```

Default connection string (override with `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, `POSTGRES_PORT`):

```
postgres://user:password@localhost:5432/db?sslmode=disable
```

The schema is plain SQL with no migration tool. After changing `schema.sql`, recreate the database (this deletes all data):

```bash
docker compose down -v && docker compose up -d --wait
```

### Tables

| Table | Key | Notes |
|---|---|---|
| `users` | `id` UUID | `email` is unique without regard to case |
| `permissions` | `id` UUID | `key` is unique |
| `user_permissions` | (`user_id`, `permission_id`) | Cascades when the user or permission is deleted |
| `sessions` | `session_id_hash` BYTEA | HMAC-SHA256 of the session token, never the raw token (see below). `rotated_at` marks the last ID rotation; `replaced_by` points a rotated-out row to its successor. Cascades when the user is deleted |

## Secrets and hashing

| Secret | Hashed with | Stored where | Why |
|---|---|---|---|
| Password | argon2id with a random salt for each hash (`internal/hashing`) | `users.hashed_password`, as a self-describing string | Passwords have little entropy, so a slow, salted hash is needed to resist offline guessing. The parameters are stored with each hash, so they can be raised later; when `Verify` reports `needsRehash`, store a fresh hash. |
| Session token | HMAC-SHA256 with a server-side pepper (`internal/token`) | `sessions.session_id_hash`, 32 bytes | Tokens are 256 bits of randomness, so a fast hash is enough. Without salt, the same token always gives the same hash, so a session can be looked up by it. The pepper means a leaked database can't be used to check tokens. |

The client keeps the raw token; the server never stores it.

### Token pepper

`TOKEN_PEPPER` is a base64-encoded secret of at least 32 bytes. It lives only in the server's environment, never in the database or the repo. Generate one and put it in `.env`:

```bash
openssl rand -base64 32
```

In production, provide it from a secrets manager. **Changing the pepper invalidates every existing session**, because stored hashes no longer match.

## Code generation

Queries live in `internal/store/queries/*.sql`. Regenerate `internal/store/db` after changing the schema or a query:

```bash
go run github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1 generate && gofmt -r 'interface{} -> any' -w internal/store/db
```

sqlc emits `interface{}`; the `gofmt` rewrite replaces it with `any`.

## Run

```bash
go run ./cmd/go-auth
```
