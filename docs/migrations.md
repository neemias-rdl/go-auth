# Migrations

The schema lives in numbered SQL files under `internal/store/migrations/`, which are embedded into the binary. Every time the app starts, `store.Migrate` (called from `app.New`) applies the files that haven't run yet, in file-name order, before the server accepts requests. When nothing is pending it costs one query.

- Applied versions are recorded in `schema_migrations` along with a SHA-256 checksum of each file.
- Each file runs in its own transaction together with its `schema_migrations` row, so a failed migration leaves nothing behind and the app refuses to start.
- A Postgres advisory lock lets only one instance migrate at a time; other instances wait, then find nothing to do.
- Editing a file that has already been applied stops startup with an error. Add a new file instead.
- If the database has a version the binary doesn't know (a newer build already migrated it), the app logs a warning and keeps going.

## Adding a migration

To change the schema, add the next file, for example `0002_add_user_name.sql`. Names must match `NNNN_description.sql` in lowercase, and each number may be used once. sqlc reads the whole folder, so run `sqlc generate` afterwards.

## Things to keep in mind

- There are no down migrations. To undo a change, write a new migration that reverses it.
- During a rolling deploy the old version still runs against the new schema, so keep changes additive: add a column, deploy, then drop the old one in a later migration. Don't rename in one step.
- Statements that can't run inside a transaction, such as `CREATE INDEX CONCURRENTLY`, aren't supported.
- The app's database user needs permission to change the schema.

## Databases created before migrations

A database created before migrations existed already has the tables but no `schema_migrations`, so `0001_init` fails with "already exists". Recreate it (this deletes all data):

```bash
docker-compose down -v && docker-compose up -d --wait
```
