# Database

## Setup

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
| `users` | `id` UUID | `email` is unique without regard to case. `deactivated_at` is set when the account is deactivated; such users can't log in or authenticate sessions |
| `permissions` | `id` UUID | `key` is unique |
| `user_permissions` | (`user_id`, `permission_id`) | Cascades when the user or permission is deleted |
| `sessions` | `session_id_hash` BYTEA | HMAC-SHA256 of the session token, never the raw token (see [security.md](security.md)). `rotated_at` marks the last ID rotation; `replaced_by` points a rotated-out row to its successor. Cascades when the user is deleted |

## Code generation

Queries live in `internal/store/queries/*.sql`. Regenerate `internal/store/db` after changing the schema or a query:

```bash
go run github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1 generate && gofmt -r 'interface{} -> any' -w internal/store/db
```

sqlc emits `interface{}`; the `gofmt` rewrite replaces it with `any`.
