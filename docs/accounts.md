# Accounts

`internal/account` manages user accounts on top of the `users` table, `internal/hashing` and `internal/mail`. A new account starts unverified and can't log in until its owner opens the link in the verification email (see [Email verification](#email-verification)).

| Method                                      | Use                                                                                                      |
| ------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| `Register(ctx, email, password)`            | Creates an unverified account, stores an argon2id hash of the password and sends the verification email. |
| `VerifyEmail(ctx, token)`                   | Marks the account that owns the token as verified and clears the token.                                  |
| `ResendVerification(ctx, email)`            | Replaces the account's token and sends a new email. Silent for unknown, verified or deactivated accounts. |
| `VerifyCredentials(ctx, email, password)`   | Checks a login. On success, create a session with `session.Create`.                                      |
| `ChangePassword(ctx, userID, current, new)` | Verifies the current password, stores the new hash and revokes every session of the user.                |
| `Deactivate(ctx, userID)`                   | Sets `deactivated_at` and revokes every session of the user. Deactivating twice keeps the original time. |
| `Get(ctx, userID)`                          | Returns the account.                                                                                     |
| `List(ctx, params)`                         | Returns a page of all accounts. See [Listing and searching](#listing-and-searching).                     |
| `Search(ctx, query, params)`                | Returns a page of the accounts whose email contains `query`.                                             |

## Validation

- **Email:** spaces are trimmed and the address is lowercased before it's stored. It must be a bare address that `net/mail.ParseAddress` accepts (no display name or angle brackets) and at most 254 bytes. Only the syntax is checked; nothing confirms that the address receives mail.
- **Password:** it must be non-empty and at most 1024 bytes. Complexity rules aren't implemented yet; they'll go in `validatePassword`, which registration and password changes share.

Invalid input is rejected before any hashing or database write.

## Errors

| Error                   | Returned when                                                                                                   |
| ----------------------- | --------------------------------------------------------------------------------------------------------------- |
| `ErrInvalidEmail`       | The email is malformed (`Register`).                                                                            |
| `ErrInvalidPassword`    | The password breaks a rule (`Register`, the new password in `ChangePassword`).                                  |
| `ErrEmailTaken`         | The email is already registered, ignoring case, including by a deactivated account.                             |
| `ErrInvalidCredentials` | The email is unknown or malformed, or the password is wrong.                                                    |
| `ErrDeactivated`        | The password is correct but the account is deactivated, or `ChangePassword` is called on a deactivated account. |
| `ErrUnverified`         | The password is correct but the email isn't verified yet (`VerifyCredentials`).                                 |
| `ErrInvalidToken`       | The verification token is malformed, unknown, expired, already used, or belongs to a deactivated account.       |
| `ErrNotFound`           | No account exists with that ID.                                                                                 |
| `ErrInvalidQuery`       | The search query is blank or contains invalid text (`Search`).                                                  |
| `ErrInvalidCursor`      | `PageParams.After` contains invalid text (`List`, `Search`).                                                    |

## Listing and searching

`List` and `Search` return accounts ordered by email, including unverified and deactivated ones. `Search` ignores case and matches the query literally anywhere in the email, so `%` and `_` aren't wildcards. It scans the table, since no index covers substring matches.

Paging uses the shared types in `internal/pageable`: `PageParams` and the generic `Page[T]`, here `Page[Account]`. `PageParams.Limit` defaults to 50 and is capped at 100. To get the next page, pass the returned `Next` as `PageParams.After`; `Next` is empty on the last page. `After` is an email rather than an offset, so accounts created or removed between calls don't make other accounts repeat or go missing.

Neither method checks permissions, so callers must authorize access themselves. Over HTTP they are available only to admins, through `GET /admin/users` (see [api.md](api.md#admin-endpoints)).

## Login and enumeration

`VerifyCredentials` returns the same `ErrInvalidCredentials` for an unknown email and for a wrong password. For an unknown email it still verifies the password against a dummy hash computed at startup, so the response takes about as long and doesn't reveal which emails are registered. `ErrDeactivated` and `ErrUnverified` are returned only after the correct password, so they reveal nothing to someone who doesn't know the password.

When a login succeeds with a hash made with outdated parameters, the password is hashed again with the current ones. If that fails, the login still succeeds.

## Changing a password

1. The caller passes the user's current password and the new one.
2. A wrong current password returns `ErrInvalidCredentials`, and nothing changes.
3. The new password is validated and hashed. Hashing runs before the transaction, so argon2 doesn't hold a database connection.
4. One transaction stores the new hash and revokes every session of the user, including the current one.

To keep the user signed in on the current device, call `session.Create` straight after a successful change and send the new token to the client.

"Forgot password" resets aren't supported yet. Email delivery now exists, so they can reuse the verification token pattern.

## Deactivation

Deactivation is permanent for now; there's no reactivation or deletion. A deactivated account can't log in, can't change its password, and its email stays reserved. Its sessions are revoked in the same transaction, and `GetSessionForAuth` also refuses any session whose user is deactivated, including tokens in the rotation grace period.

## Email verification

`account.New` takes a `Verification` with the token hasher, a `mail.Mailer`, the public base URL and the token lifetime (`VERIFICATION_TTL`, 24 hours by default). It refuses to start if any of them is missing.

1. `Register` creates the user and stores a verification token in one transaction. Only the token's HMAC-SHA256 hash and its expiry are stored on the user's row, like session tokens (see [secrets-hashing.md](secrets-hashing.md)).
2. After the transaction commits, the raw token is emailed as a link: `{APP_BASE_URL}/auth/verify?token=<token>`.
3. `VerifyEmail` hashes the token and, in a single `UPDATE`, sets `verified_at` and clears the token, but only if the token matches, hasn't expired, and the account is still unverified and active. Each link therefore works once.
4. `VerifyCredentials` returns `ErrUnverified` until `verified_at` is set.

Sending is best effort. A failed or slow send (5-second limit) is logged as `verification email failed` and doesn't fail registration; the user can ask for a new email.

`ResendVerification` issues a new token, which replaces the old one, so earlier links stop working, and the expiry starts again. For unknown, verified and deactivated accounts it returns `nil` without sending anything, so the response doesn't reveal account state. Requests are limited per IP and per email (see [Rate limiting](#rate-limiting)).

Accounts created before migration `0002_email_verification` have no `verified_at`, so they must verify through a resend before they can log in again.

## Rate limiting

`internal/ratelimit` slows down password guessing, mass registration and email flooding. The limits are in `ratelimit.DefaultConfig` and listed in [api.md](api.md#rate-limits). `RATE_LIMIT_ENABLED=false` turns them off.

- `Hit` counts an attempt in Postgres with a single upsert and returns a `*LimitedError` once the limit is exceeded. Handlers call it before any password hashing, so parallel requests can't slip past and rejected ones don't cost an argon2 run.
- Keys are HMAC-SHA256 hashes made with `TOKEN_PEPPER`, so the table holds no emails or IPs.
- Login checks the IP limit, then IP and email, then email. A client stopped by its own limit doesn't use up the account's.
- The email limit slows guessing spread over many IPs, but anyone can use it up and block that account's logins until the hour ends. That is why it's much looser than the others.
- If the database can't be reached, the request fails with `500` rather than skipping the limit.

Limits per IP depend on the app seeing real client addresses (see [deployment.md](deployment.md#client-ip-behind-the-proxy)).
