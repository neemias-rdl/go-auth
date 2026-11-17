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
| `sessions` | `session_id_hash` BYTEA | Store a hash of the session ID, never the raw ID; cascades when the user is deleted |

## Code generation

Queries live in `internal/store/queries/*.sql`. Regenerate `internal/store/db` after changing the schema or a query:

```bash
go run github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1 generate
```

## Run

```bash
go run ./cmd/go-auth
```
