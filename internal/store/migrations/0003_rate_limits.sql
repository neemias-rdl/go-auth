-- Unlogged: cheaper writes, and losing the counters after a crash is acceptable.
CREATE UNLOGGED TABLE rate_limits (
    key        BYTEA PRIMARY KEY,
    hits       INTEGER NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
) WITH (fillfactor = 70);
