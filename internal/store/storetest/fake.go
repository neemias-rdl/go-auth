package storetest

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"go-auth/internal/store/db"
)

// Store is an in-memory store that mirrors the session, user, permission and rate limit queries in
// internal/store/queries. Unimplemented db.Querier methods panic.
// Sessions of users not in Users are treated as belonging to active users.
type Store struct {
	db.Querier
	Rows        map[string]*db.Session
	Users       map[uuid.UUID]*db.User
	Permissions map[uuid.UUID]*db.Permission
	Grants      map[grant]struct{}
	RateLimits  map[string]db.HitRateLimitRow
	Now         func() time.Time
	Touches     int
	TXs         int
}

func New() *Store {
	return &Store{
		Rows:        make(map[string]*db.Session),
		Users:       make(map[uuid.UUID]*db.User),
		Permissions: make(map[uuid.UUID]*db.Permission),
		Grants:      make(map[grant]struct{}),
		RateLimits:  make(map[string]db.HitRateLimitRow),
	}
}

func (f *Store) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

func (f *Store) WithTx(_ context.Context, fn func(q db.Querier) error) error {
	f.TXs++
	return fn(f)
}

func (f *Store) CreateSession(_ context.Context, arg db.CreateSessionParams) (db.Session, error) {
	row := &db.Session{
		SessionIDHash: arg.SessionIDHash,
		UserID:        arg.UserID,
		StartedAt:     arg.Now,
		LastSeenAt:    arg.Now,
		RotatedAt:     arg.Now,
		ExpiresAt:     arg.ExpiresAt,
	}
	f.Rows[string(arg.SessionIDHash)] = row
	return *row, nil
}

func (f *Store) GetSessionForAuth(_ context.Context, arg db.GetSessionForAuthParams) (db.Session, error) {
	row, ok := f.Rows[string(arg.SessionIDHash)]
	if !ok ||
		!f.userActive(row.UserID) ||
		!row.ExpiresAt.After(arg.Now) ||
		!row.LastSeenAt.After(arg.IdleCutoff) ||
		(row.RevokedAt != nil && (row.ReplacedBy == nil || !row.RevokedAt.After(arg.GraceCutoff))) {
		return db.Session{}, pgx.ErrNoRows
	}
	return *row, nil
}

func (f *Store) GetSessionForUpdate(_ context.Context, hash []byte) (db.Session, error) {
	row, ok := f.Rows[string(hash)]
	if !ok {
		return db.Session{}, pgx.ErrNoRows
	}
	return *row, nil
}

func (f *Store) TouchSession(_ context.Context, arg db.TouchSessionParams) (int64, error) {
	row, ok := f.Rows[string(arg.SessionIDHash)]
	if !ok || row.RevokedAt != nil || !row.LastSeenAt.Before(arg.TouchCutoff) {
		return 0, nil
	}
	row.LastSeenAt = arg.Now
	f.Touches++
	return 1, nil
}

func (f *Store) RotateSession(_ context.Context, arg db.RotateSessionParams) (db.Session, error) {
	old, ok := f.Rows[string(arg.OldHash)]
	if !ok {
		return db.Session{}, pgx.ErrNoRows
	}
	row := &db.Session{
		SessionIDHash: arg.NewHash,
		UserID:        old.UserID,
		StartedAt:     old.StartedAt,
		LastSeenAt:    arg.Now,
		RotatedAt:     arg.Now,
		ExpiresAt:     old.ExpiresAt,
	}
	f.Rows[string(arg.NewHash)] = row
	return *row, nil
}

func (f *Store) MarkReplaced(_ context.Context, arg db.MarkReplacedParams) (int64, error) {
	row, ok := f.Rows[string(arg.OldHash)]
	if !ok || row.RevokedAt != nil {
		return 0, nil
	}
	row.RevokedAt, row.ReplacedBy = &arg.Now, arg.NewHash
	return 1, nil
}

func (f *Store) RevokeSessionChain(_ context.Context, arg db.RevokeSessionChainParams) (int64, error) {
	if _, ok := f.Rows[string(arg.SessionIDHash)]; !ok {
		return 0, nil
	}
	chain := map[string]bool{string(arg.SessionIDHash): true}
	for grew := true; grew; {
		grew = false
		for key, row := range f.Rows {
			if chain[key] {
				if row.ReplacedBy != nil && !chain[string(row.ReplacedBy)] {
					chain[string(row.ReplacedBy)], grew = true, true
				}
				continue
			}
			if row.ReplacedBy != nil && chain[string(row.ReplacedBy)] {
				chain[key], grew = true, true
			}
		}
	}
	for key := range chain {
		f.revoke(f.Rows[key], arg.Now)
	}
	return int64(len(chain)), nil
}

func (f *Store) RevokeUserSessions(_ context.Context, arg db.RevokeUserSessionsParams) (int64, error) {
	var n int64
	for _, row := range f.Rows {
		if row.UserID == arg.UserID && (row.RevokedAt == nil || row.ReplacedBy != nil) {
			f.revoke(row, arg.Now)
			n++
		}
	}
	return n, nil
}

func (f *Store) DeleteDeadSessions(_ context.Context, cutoff time.Time) (int64, error) {
	var n int64
	for key, row := range f.Rows {
		if !row.ExpiresAt.After(cutoff) || !row.LastSeenAt.After(cutoff) ||
			(row.RevokedAt != nil && !row.RevokedAt.After(cutoff)) {
			delete(f.Rows, key)
			n++
		}
	}
	return n, nil
}

func (f *Store) revoke(row *db.Session, now time.Time) {
	if row.RevokedAt == nil {
		row.RevokedAt = &now
	}
	row.ReplacedBy = nil
}

func (f *Store) LiveCount(userID uuid.UUID) int {
	n := 0
	for _, row := range f.Rows {
		if row.UserID == userID && row.RevokedAt == nil {
			n++
		}
	}
	return n
}
