ALTER TABLE users
    ADD COLUMN verified_at             TIMESTAMPTZ,
    ADD COLUMN verification_token_hash BYTEA,
    ADD COLUMN verification_expires_at TIMESTAMPTZ;

CREATE UNIQUE INDEX users_verification_token_hash_key
    ON users (verification_token_hash)
    WHERE verification_token_hash IS NOT NULL;
