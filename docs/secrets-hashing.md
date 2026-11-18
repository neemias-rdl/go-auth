# Secrets and hashing

| Secret | Hashed with | Stored where | Why |
|---|---|---|---|
| Password | argon2id with a random salt for each hash (`internal/hashing`) | `users.hashed_password`, as a self-describing string | Passwords have little entropy, so a slow, salted hash is needed to resist offline guessing. The parameters are stored with each hash, so they can be raised later; when `Verify` reports `needsRehash`, store a fresh hash. |
| Session token | HMAC-SHA256 with a server-side pepper (`internal/token`) | `sessions.session_id_hash`, 32 bytes | Tokens are 256 bits of randomness, so a fast hash is enough. Without salt, the same token always gives the same hash, so a session can be looked up by it. The pepper means a leaked database can't be used to check tokens. |
| Email verification token | Same as session tokens (`internal/token`) | `users.verification_token_hash`, 32 bytes | Same reasoning: 256 random bits, looked up by hash, useless to someone with only the database. Cleared once used. |

The client keeps the raw token; the server never stores it.

## Token pepper

`TOKEN_PEPPER` is a base64-encoded secret of at least 32 bytes. It lives only in the server's environment, never in the database or the repo. Generate one and put it in `.env`:

```bash
openssl rand -base64 32
```

In production, provide it from a secrets manager. **Changing the pepper invalidates every existing session and pending verification link**, because stored hashes no longer match.
