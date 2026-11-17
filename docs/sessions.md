# Sessions

`internal/session` manages the session lifecycle on top of `internal/token` and the `sessions` table.

![Session lifecycle](assets/go-auth-session-lifecycle.png)

| Method                            | Use                                                                                                                                                             |
| --------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Create(ctx, userID)`             | After login. Returns the session token for the client.                                                                                                          |
| `Authenticate(ctx, sessionToken)` | On every request. Validates the token, updates `last_seen_at`, and rotates the token when it's due. A non-empty `rotatedToken` must replace the client's token. |
| `Rotate(ctx, sessionToken)`       | Forces a new token, for example after a password change.                                                                                                        |
| `End(ctx, sessionToken)`          | Logout. Revokes the session and every token rotated from it.                                                                                                    |
| `EndAll(ctx, userID)`             | Logs the user out on every device.                                                                                                                              |
| `Cleanup(ctx)`                    | Run periodically to delete dead rows.                                                                                                                           |

## Timeouts and defaults

| Setting         | Default | Meaning                                                                         |
| --------------- | ------- | ------------------------------------------------------------------------------- |
| `IdleTTL`       | 30m     | The session expires when there's no activity for this long.                     |
| `AbsoluteTTL`   | 24h     | The hard limit from login. It's never extended, even by rotation.               |
| `RotateEvery`   | 15m     | The session gets a new token once this long has passed since the last rotation. |
| `RotationGrace` | 30s     | After a rotation, the previous token still works for this long.                 |
| `TouchInterval` | 1m      | The shortest gap between `last_seen_at` writes.                                 |
| `Retention`     | 7d      | How long dead rows are kept before `Cleanup` deletes them.                      |

`Config.Validate` requires every value to be greater than 0, and also `IdleTTL < AbsoluteTTL`, `RotateEvery < IdleTTL`, `RotationGrace < RotateEvery` and `TouchInterval < IdleTTL`.

## Rotation and grace

A rotation adds a new row that keeps the original `started_at` and `expires_at`. It sets the old row's `revoked_at` and points its `replaced_by` at the new row. During `RotationGrace`, requests that still carry the old token resolve to the new session. That covers parallel requests sent before the client received the new token. The row is locked (`SELECT … FOR UPDATE`), so concurrent requests produce exactly one rotation. `End` revokes the whole chain and ends any grace period right away.

Every query takes `now` from the service's clock instead of calling SQL `now()`, so tests can control time.

A user's sessions all end when the account is deactivated or its password is changed (see [accounts.md](accounts.md)). Sessions of a deactivated user are also refused at lookup.

Sessions end for everyone when the token pepper changes or when the database is recreated (`docker-compose down -v`).
