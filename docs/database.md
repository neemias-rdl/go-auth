# Database

## Setup

Copy the example env file first (`.env` is git-ignored):

```bash
cp .env.example .env
```

Postgres 17 runs via Docker Compose. The container starts empty; the app creates the schema on startup (see [Migrations](#migrations)).

```bash
docker-compose up -d --wait
```

Default connection string (override with `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, `POSTGRES_PORT`):

```
postgres://user:password@localhost:5432/db?sslmode=disable
```

## Migrations

The schema lives in numbered SQL files under `internal/store/migrations/`, which are embedded into the binary. Every time the app starts, `store.Migrate` (called from `app.New`) applies the files that haven't run yet, in file-name order, before the server accepts requests. When nothing is pending it costs one query.

- Applied versions are recorded in `schema_migrations` along with a SHA-256 checksum of each file.
- Each file runs in its own transaction together with its `schema_migrations` row, so a failed migration leaves nothing behind and the app refuses to start.
- A Postgres advisory lock lets only one instance migrate at a time; other instances wait, then find nothing to do.
- Editing a file that has already been applied stops startup with an error. Add a new file instead.
- If the database has a version the binary doesn't know (a newer build already migrated it), the app logs a warning and keeps going.

To change the schema, add the next file, for example `0002_add_user_name.sql`. Names must match `NNNN_description.sql` in lowercase, and each number may be used once. sqlc reads the whole folder, so run `sqlc generate` afterwards.

Things to keep in mind:

- There are no down migrations. To undo a change, write a new migration that reverses it.
- During a rolling deploy the old version still runs against the new schema, so keep changes additive: add a column, deploy, then drop the old one in a later migration. Don't rename in one step.
- Statements that can't run inside a transaction, such as `CREATE INDEX CONCURRENTLY`, aren't supported.
- The app's database user needs permission to change the schema.

A database created before migrations existed already has the tables but no `schema_migrations`, so `0001_init` fails with "already exists". Recreate it (this deletes all data):

```bash
docker-compose down -v && docker-compose up -d --wait
```

### Tables

| Table              | Key                          | Notes                                                                                                                                                                                                                       |
| ------------------ | ---------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `users`            | `id` UUID                    | `email` is unique without regard to case. `deactivated_at` is set when the account is deactivated; such users can't log in or authenticate sessions                                                                         |
| `permissions`      | `id` UUID                    | `key` is unique                                                                                                                                                                                                             |
| `user_permissions` | (`user_id`, `permission_id`) | Cascades when the user or permission is deleted                                                                                                                                                                             |
| `sessions`         | `session_id_hash` BYTEA      | HMAC-SHA256 of the session token, never the raw token (see [security.md](security.md)). `rotated_at` marks the last ID rotation; `replaced_by` points a rotated-out row to its successor. Cascades when the user is deleted |

## Code generation

Queries live in `internal/store/queries/*.sql`. Regenerate `internal/store/db` after changing the schema or a query:

```bash
go run github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1 generate && gofmt -r 'interface{} -> any' -w internal/store/db
```

sqlc emits `interface{}`; the `gofmt` rewrite replaces it with `any`.
