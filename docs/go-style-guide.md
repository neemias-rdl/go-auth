# Go style guide

How I write Go. Follow it closely when writing or changing Go code for me.

It is drawn from two projects: `go-auth` (main reference) and `dungeon_generator` (mostly handwritten). Where they differ, `go-auth` wins for services. In an existing project, match the surrounding code first, then this guide.

## Principles

1. **Plain code over clever code.** Small structs, plain functions, early returns.
2. **Standard library first.** Add a dependency only when it does something substantial (`pgx`, `sqlc`, `templ`, `argon2`). No web frameworks, routers, ORMs, DI containers, or assertion and mock libraries.
3. **Dependencies are explicit.** Pass in the clock, RNG, logger, store and env lookup. No `init()` and no mutable package globals.
4. **Fail early.** Validate config and dependencies in constructors, so a value that exists is usable.
5. **Build only what is needed now.** No speculative options, layers or interfaces.
6. **Names explain what, comments explain why.** Most functions need no comment.

## Project layout

- `cmd/<name>/main.go` stays thin. `main` calls `run() error`, logs the error and exits.
- `internal/` holds application code, one package per domain: `account`, `session`, `authz`. `pkg/` is only for code meant to be imported.
- `internal/app` loads config and wires everything by hand in `New`. No other package builds the whole graph.
- Dependencies point one way: handlers → services → store. Domain packages know nothing about HTTP. If two packages need each other, compose them one level above.
- Name packages by what they hold, short and singular. Avoid new `utils`, `common` or `helpers` packages; put the function next to its caller.
- Split files by topic (`service.go`, `config.go`, `list.go`, `dtos.go`), not one file per type.

## Naming

- Short names in small scopes (`u`, `n`, `tx`, `cfg`), descriptive ones where values could be confused (`rotatedToken`, `childRoom`, `maxPicksPerTable`).
- One- or two-letter receivers, the same for every method of a type.
- Constructors: `New` when the package has one main type, otherwise `NewSMTP`, `NewTileGrid`.
- Conversions: `toAccount`, `toAccountResponse`. Checks that read as questions: `Active()`, `InBounds()`, `IsValid()`.
- `ID`, `URL`, `TTL` keep their capitals: `roomID`, not `roomId`.
- Named constants for limits and tuning values, one per concept. Two limits that happen to be equal still get two names.
- Unexported by default. Export only what another package uses.

## Functions and control flow

- Handle errors and edge cases first and return. Keep the main path unindented, and avoid `else` after a return.
- In loops, `continue` past what doesn't apply.
- Extract a helper when a block has its own name (`findCandidates`, `entryAllowed`, `placeEntry`), not just to shorten a function.
- Name compound conditions before testing them: `validScheme`, `validHost`, `preflight`.
- `switch` for three or more cases, including `switch { case ... }` for validation.
- Parameter order: `ctx`, then dependencies, then inputs. In code that uses randomness, `rng` goes last.
- Name results when types repeat, or when a `defer` changes the error. No naked returns.
- Blank lines separate steps, not every statement. `if err != nil` goes directly under the call.

```go
u, err := s.store.GetUserByEmail(ctx, normalized)
if errors.Is(err, pgx.ErrNoRows) {
	return Account{}, ErrInvalidCredentials
}
if err != nil {
	return Account{}, fmt.Errorf("account: lookup: %w", err)
}
```

## Types and interfaces

- Return concrete types. Define a small interface where it is consumed, when there is a second implementation or a test needs a fake (`Mailer`, `Pinger`, `PermissionChecker`).
- Small data types are values and return zero values on error (`Account{}, err`). Services and stateful types are pointers.
- Typed strings with constants for data that is serialized (`type TagName string`). Write enum values out; I don't use `iota`.
- Group many settings in a `Config` or `Params` struct with a `DefaultConfig` variable. No functional options.
- Pointer fields only for truly optional values, such as `DeactivatedAt *time.Time`.
- Use generics when the logic really is type-independent (`Graph[T]`, `Page[T]`).
- Keep database, domain and API types separate, with explicit conversion functions.
- Keyed struct literals, except for tiny obvious types.

## Constructors and config

```go
func New(store Store, tokens *token.Hasher, cfg Config, now func() time.Time) (*Service, error) {
	if store == nil || tokens == nil {
		return nil, ErrNilDependency
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	return &Service{store: store, tokens: tokens, cfg: cfg, now: now}, nil
}
```

- Load config from the environment once, through `LoadConfig(getenv func(string) string)`, starting from defaults.
- Every invalid setting has its own error naming the variable and what it accepts.
- Defaults are safe. Insecure behaviour is opt-in and logs a warning at startup.

## Errors

- Sentinel errors in a `var` block at the top of the package, prefixed with the package name: `errors.New("account: invalid email")`. Export only those callers check.
- Wrap unexpected errors once per layer with the operation: `fmt.Errorf("account: lookup: %w", err)`. No "failed to".
- Translate lower-level errors at the boundary: `pgx.ErrNoRows` becomes `ErrNotFound`.
- Check with `errors.Is` and `errors.AsType`, never by comparing strings.
- Return an error or log it, not both. The top level logs.
- Ignore an error only on purpose, with `_ =` and a comment when the reason isn't obvious.
- `panic` only for programmer mistakes during setup.

## Comments

- Default to none. Don't restate the name, even on exported functions.
- Comment the non-obvious: security reasons, ordering, concurrency, best-effort behaviour, format or usage constraints.
- One or two short sentences. No commented-out code, section banners or step narration.

```go
// Best effort: a failed rehash must not fail an otherwise valid login.
```

## HTTP

- `http.ServeMux` with method patterns (`"POST /auth/login"`), all listed in one `Routes()` method.
- Handlers only decode, call a service, map the error and write the response. Business rules live in services.
- Request and response types are unexported, live in `dtos.go`, and use `snake_case` JSON. Never serialize a database or domain type directly.
- Every response uses the same envelope: `data` or `error`.
- Decode strictly: check the content type, limit the body, reject unknown fields and trailing data.
- One error-mapping function per domain (`writeAccountError`). Clients get a short generic message; the real cause goes to the log.
- Middleware has the shape `func(http.Handler) http.Handler`.
- Set server timeouts and shut down gracefully.

## Database

- Postgres with `pgx`. SQL lives in `.sql` files, with Go generated by `sqlc`. Never edit generated code or build queries from strings.
- Numbered migrations, never edited once applied.
- Multi-step writes go through `WithTx(ctx, func(q db.Querier) error)`.
- Put state conditions in the `WHERE` clause and check the affected row count, rather than reading and then writing.
- Pass `now` into queries instead of calling `now()` in SQL.
- Paginate with a cursor, with a default and a maximum page size.

## Context, concurrency and logging

- `ctx` is the first parameter of anything that does I/O. Never store it in a struct.
- Add goroutines only when needed. Each one has a clear owner and a way to stop.
- Use `slog` with a short lowercase message and key-value pairs: `slog.Info("session cleanup", "deleted", n)`. The error key is `err`.
- Never log passwords, tokens, cookies or request bodies. The development-only log mailer is the one exception.

## Determinism

- Time comes from an injected `now`. Randomness comes from an injected `*rand.Rand` (`math/rand/v2`); secrets use `crypto/rand`.
- The same seed must give the same result, so never let map iteration order affect output. Keep a slice in insertion order.

## Modern Go

Check the version in `go.mod` first, then prefer: `for i := range n`, `for range n`, `min`/`max`, `slices`, `cmp.Or`, `strings.Cut`, `strings.SplitSeq`, `errors.AsType`, `omitzero`, `any`.

## Tests

- Standard `testing` only, in the same package as the code. Plain `if` checks with `got ..., want ...` messages.
- Test behaviour through the public API: normal path, limits, and each error with `errors.Is`.
- Tables with `name` and `t.Run` for many inputs to one function; separate, named tests for flows.
- A `newHarness(t)` builds the service with fakes and a controllable clock. Helpers call `t.Helper()`.
- Handwritten in-memory fakes, no mocks. Never sleep; move the clock.
- `t.Fatal` when the test can't continue, `t.Error` for independent checks.
- HTTP tests use `httptest` against the real routes. SQL is tested against real Postgres and skipped when `DATABASE_URL` is unset.

## Formatting

- `gofmt` always. Imports in three groups: standard library, third party, this module.
- No hard line limit. Keep signatures on one line unless they become hard to read, then one parameter per line.
- File order: errors and constants, types, constructor, exported methods, unexported helpers.

## Don't copy these

They exist in my code, but they are leftovers, not preferences:

- `for _ = range n` (use `for range n`) and `roomId`
- `fmt.Errorf` with a fixed message (use `errors.New`)
- An unchecked error from a call, as in `spawner.Spawn` placing the player and stairs
- Pointer receivers on small read-only values such as `Vector` and `Rect`
- Comments that label a step, such as `// spawn` or `// subtract cost`

## Before finishing

1. The diff contains only what was asked for.
2. `gofmt -l .` lists no file you touched, and generated code is up to date.
3. `go vet ./...` and `go test ./...`, when the plan includes checks. Say so if they weren't run.
4. Docs are updated if behaviour, configuration or endpoints changed.
