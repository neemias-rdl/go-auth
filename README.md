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
  token/              # Token creation and validation (e.g. JWT)
  hashing/            # Password hashing and verification
  session/            # Session models and services
  account/            # Account (user) models and services
```

## Run

```bash
go run ./cmd/go-auth
```
