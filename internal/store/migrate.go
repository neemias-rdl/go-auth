package store

import (
	"context"
	"crypto/sha256"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

var (
	//go:embed migrator/lock.sql
	lockSQL string
	//go:embed migrator/unlock.sql
	unlockSQL string
	//go:embed migrator/create_table.sql
	createTableSQL string
	//go:embed migrator/applied.sql
	appliedSQL string
	//go:embed migrator/record.sql
	recordSQL string
)

// migrationLockKey names the advisory lock that lets only one instance migrate at a time.
const migrationLockKey int64 = 0x676f5f61757468

var migrationName = regexp.MustCompile(`^\d{4}_[a-z0-9_]+\.sql$`)

type migration struct {
	version  string
	sql      string
	checksum []byte
}

func (s *Store) Migrate(ctx context.Context) ([]string, error) {
	sub, err := fs.Sub(migrationFiles, "migrations")
	if err != nil {
		return nil, fmt.Errorf("store: migrations: %w", err)
	}
	return migrate(ctx, s.pool, sub)
}

func migrate(ctx context.Context, pool *pgxpool.Pool, fsys fs.FS) (applied []string, err error) {
	migrations, err := loadMigrations(fsys)
	if err != nil {
		return nil, err
	}

	conn, err := pool.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("store: migrate: acquire conn: %w", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, lockSQL, migrationLockKey); err != nil {
		return nil, fmt.Errorf("store: migrate: lock: %w", err)
	}
	defer func() {
		if _, uErr := conn.Exec(context.WithoutCancel(ctx), unlockSQL, migrationLockKey); uErr != nil {
			err = errors.Join(err, fmt.Errorf("store: migrate: unlock: %w", uErr))
		}
	}()

	if _, err := conn.Exec(ctx, createTableSQL); err != nil {
		return nil, fmt.Errorf("store: migrate: create schema_migrations: %w", err)
	}

	done, err := appliedChecksums(ctx, conn.Conn())
	if err != nil {
		return nil, err
	}

	known := make(map[string]bool, len(migrations))
	for _, m := range migrations {
		known[m.version] = true
		if sum, ok := done[m.version]; ok {
			if !slices.Equal(sum, m.checksum) {
				return applied, fmt.Errorf("store: migrate: %s was changed after it was applied; add a new migration instead", m.version)
			}
			continue
		}
		if err := apply(ctx, conn.Conn(), m); err != nil {
			return applied, err
		}
		slog.Info("migration applied", "version", m.version)
		applied = append(applied, m.version)
	}

	for v := range done {
		if !known[v] {
			slog.Warn("database has a migration this binary doesn't know", "version", v)
		}
	}
	return applied, nil
}

func loadMigrations(fsys fs.FS) ([]migration, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("store: migrations: %w", err)
	}
	var out []migration
	for _, e := range entries {
		if e.IsDir() || path.Ext(e.Name()) != ".sql" {
			continue
		}
		if !migrationName.MatchString(e.Name()) {
			return nil, fmt.Errorf("store: migrations: %q must be named NNNN_description.sql", e.Name())
		}
		body, err := fs.ReadFile(fsys, e.Name())
		if err != nil {
			return nil, fmt.Errorf("store: migrations: %w", err)
		}
		sum := sha256.Sum256(body)
		out = append(out, migration{
			version:  strings.TrimSuffix(e.Name(), ".sql"),
			sql:      string(body),
			checksum: sum[:],
		})
	}
	for i := 1; i < len(out); i++ {
		if out[i].version[:4] == out[i-1].version[:4] {
			return nil, fmt.Errorf("store: migrations: %s and %s share a number", out[i-1].version, out[i].version)
		}
	}
	return out, nil
}

func appliedChecksums(ctx context.Context, conn *pgx.Conn) (map[string][]byte, error) {
	rows, err := conn.Query(ctx, appliedSQL)
	if err != nil {
		return nil, fmt.Errorf("store: migrate: read schema_migrations: %w", err)
	}
	done := make(map[string][]byte)
	var (
		version string
		sum     []byte
	)
	if _, err := pgx.ForEachRow(rows, []any{&version, &sum}, func() error {
		done[version] = slices.Clone(sum)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("store: migrate: read schema_migrations: %w", err)
	}
	return done, nil
}

func apply(ctx context.Context, conn *pgx.Conn, m migration) error {
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, m.sql); err != nil {
			return fmt.Errorf("store: migrate: %s: %w", m.version, err)
		}
		if _, err := tx.Exec(ctx, recordSQL, m.version, m.checksum); err != nil {
			return fmt.Errorf("store: migrate: record %s: %w", m.version, err)
		}
		return nil
	})
}
