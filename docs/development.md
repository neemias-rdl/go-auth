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

```bash
go run ./cmd/go-auth
```
