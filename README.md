# go-auth

Go authentication middleware and client.

## Architecture overview

![Architecture diagram](docs/assets/go-auth-arch-diagram.png)

## Structure

```
Caddyfile             # HTTPS and load balancing in front of the app
Dockerfile            # App image (distroless, non-root)
docker-compose.yml    # Caddy, the web client, two app instances, Postgres and optional Mailpit
cmd/
  go-auth/main.go     # Entry point: loads config, builds the app, runs it
pkg/                  # Public, importable packages
  handlers/           # HTTP endpoints under /auth and /admin
  middleware/         # Session authentication, permission checks, cookie helpers, CORS, request logging
internal/             # Private application code
  app/                # Config from env and wiring of all services into the server
  store/              # Database connection and table setup
    migrations/       #   Numbered SQL migrations, applied on startup (source of truth for sqlc)
    queries/          #   sqlc query files
    db/               #   sqlc-generated code (do not edit)
    store.go          #   Pool, Close, WithTx
    migrate.go        #   Migration runner
    migrator/         #   SQL used by the migration runner
    storetest/        #   In-memory fake of the session, user, permission and rate limit queries, for tests
  pageable/           # Shared pagination types: PageParams and the generic Page[T]
  token/              # Session token generation and peppered hashing
  hashing/            # Password hashing and verification
  mail/               # Mailer interface, SMTP sender and log-only sender
  session/            # Session lifecycle service
  ratelimit/          # Attempt limits per IP, email and user
  authz/              # Permissions: checks, grants, built-in keys and seeding
  account/            # Registration, email verification, login checks, password changes, deactivation
```

## Quick start

```bash
cp .env.example .env
openssl rand -base64 32   # paste as TOKEN_PEPPER in .env
docker-compose up -d --build --wait
go test ./...
```

## Docs

- [Database](docs/database.md): Postgres setup, tables and sqlc code generation
- [Migrations](docs/migrations.md): how the schema is applied on startup and how to add a change
- [Secrets and hashing](docs/secrets-hashing.md): password hashing, token hashing and the pepper
- [Accounts](docs/accounts.md): registration, email verification, login checks, password changes and deactivation
- [Sessions](docs/sessions.md): lifecycle, timeouts, rotation and grace
- [Authorization](docs/authorization.md): permissions, the RequirePermission middleware and bootstrapping an admin
- [HTTP API](docs/api.md): endpoints, request bodies, status codes and session transport
- [Deployment](docs/deployment.md): Docker image, Caddy load balancing, HTTPS and client IPs
- [Development](docs/development.md): tests, configuration, running the app, email and logging
