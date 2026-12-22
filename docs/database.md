# Database

## Setup

Copy the example env file first (`.env` is git-ignored):

```bash
cp .env.example .env
```

Postgres 17 runs via Docker Compose. The container starts empty; the app creates the schema on startup (see [Migrations](migrations.md)).

```bash
docker-compose up -d --wait
```

Default connection string (override with `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, `POSTGRES_PORT`):

```
postgres://user:password@localhost:5432/db?sslmode=disable
```

## Tables


| Table              | Key                          | Notes                                                                                                                                                                                                                       |
| ------------------ | ---------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `users`            | `id` UUID                    | `email` is unique without regard to case. `deactivated_at` is set when the account is deactivated; such users can't log in or authenticate sessions. `verified_at` is set once the email is verified; until then login is refused. `verification_token_hash` (HMAC-SHA256 of the emailed token, unique when set) and `verification_expires_at` hold the pending token and are cleared on verification                                                                         |
| `permissions`      | `id` UUID                    | `key` is unique (see [authorization.md](authorization.md))                                                                                                                                                                                                          |
| `user_permissions` | (`user_id`, `permission_id`) | Cascades when the user or permission is deleted                                                                                                                                                                             |
| `sessions`         | `session_id_hash` BYTEA      | HMAC-SHA256 of the session token, never the raw token (see [secrets-hashing.md](secrets-hashing.md)). `rotated_at` marks the last ID rotation; `replaced_by` points a rotated-out row to its successor. Cascades when the user is deleted |
| `rate_limits` | `key` BYTEA | HMAC-SHA256 of the rule and the IP, email or user it counts. `hits` is the count in the window that ends at `expires_at`. The table is `UNLOGGED`: writes are cheaper, but Postgres empties it after a crash and doesn't replicate it, so counters start over |

## Code generation

Queries live in `internal/store/queries/*.sql`. Regenerate `internal/store/db` after changing the schema or a query:

```bash
go run github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1 generate && gofmt -r 'interface{} -> any' -w internal/store/db
```

sqlc emits `interface{}`; the `gofmt` rewrite replaces it with `any`.
