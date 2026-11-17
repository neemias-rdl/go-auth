# Accounts

`internal/account` manages user accounts on top of the `users` table and `internal/hashing`. There's no email confirmation yet, so an account is active as soon as it's registered.

| Method                                      | Use                                                                                                      |
| ------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| `Register(ctx, email, password)`            | Creates an active account and stores an argon2id hash of the password.                                   |
| `VerifyCredentials(ctx, email, password)`   | Checks a login. On success, create a session with `session.Create`.                                      |
| `ChangePassword(ctx, userID, current, new)` | Verifies the current password, stores the new hash and revokes every session of the user.                |
| `Deactivate(ctx, userID)`                   | Sets `deactivated_at` and revokes every session of the user. Deactivating twice keeps the original time. |
| `Get(ctx, userID)`                          | Returns the account.                                                                                     |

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
| `ErrNotFound`           | No account exists with that ID.                                                                                 |

## Login and enumeration

`VerifyCredentials` returns the same `ErrInvalidCredentials` for an unknown email and for a wrong password. For an unknown email it still verifies the password against a dummy hash computed at startup, so the response takes about as long and doesn't reveal which emails are registered. `ErrDeactivated` is returned only after the correct password, so it reveals nothing to someone who doesn't know the password.

When a login succeeds with a hash made with outdated parameters, the password is hashed again with the current ones. If that fails, the login still succeeds.

## Changing a password

1. The caller passes the user's current password and the new one.
2. A wrong current password returns `ErrInvalidCredentials`, and nothing changes.
3. The new password is validated and hashed. Hashing runs before the transaction, so argon2 doesn't hold a database connection.
4. One transaction stores the new hash and revokes every session of the user, including the current one.

To keep the user signed in on the current device, call `session.Create` straight after a successful change and send the new token to the client.

"Forgot password" resets aren't supported yet, because they need email delivery.

## Deactivation

Deactivation is permanent for now; there's no reactivation or deletion. A deactivated account can't log in, can't change its password, and its email stays reserved. Its sessions are revoked in the same transaction, and `GetSessionForAuth` also refuses any session whose user is deactivated, including tokens in the rotation grace period.
