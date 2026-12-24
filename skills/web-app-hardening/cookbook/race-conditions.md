# race-conditions (A04 Insecure Design): race-condition

As of: 2026-12-24. Maps to CWE-362 (and CWE-367, time-of-check to time-of-use). OWASP API Security 2023: API6 (unrestricted access to sensitive business flows).

## What it is
A handler reads a value, checks it, then writes: "is the coupon unused? then mark it used and apply the discount", "is the balance at least the amount? then subtract it". Two requests sent at the same moment both pass the check before either writes. Automated attackers send 20 to 50 copies in one burst (HTTP/2 single-packet attacks), so a race that a person could never hit is routine for them: coupons redeemed many times, balances withdrawn twice, invite or vote limits exceeded, gift cards spent in parallel.

`surface.py` marks state-changing routes whose path names money, coupons, quotas or votes as `race_prone`. Check each one in the route review and fill in `concurrency`.

## What to look for
- A read (`findOne`, `SELECT`, `get`) followed by a separate write (`save`, `UPDATE`) of the same row, with the check in application code between them.
- No database transaction, or a transaction at the default isolation level (READ COMMITTED lets both readers see the old value).
- No unique constraint that would make the second write fail (one redemption row per coupon and user).
- A counter updated as `x = x - n` computed in the app instead of in the database.

## Fix (change class: local)
- Make the check and the write one atomic statement, and act on the affected-row count:

```sql
UPDATE accounts SET balance = balance - :amount WHERE id = :id AND balance >= :amount;  -- 0 rows: refuse
UPDATE coupons SET used_at = now() WHERE code = :code AND used_at IS NULL;             -- 0 rows: already used
```

- Or lock the row for the duration of the check: `SELECT ... FOR UPDATE` inside a transaction (Django `select_for_update()`, Rails `lock!`, Sequelize `lock: t.LOCK.UPDATE`, JPA `@Lock(PESSIMISTIC_WRITE)`), or use optimistic locking with a version column and retry.
- A unique constraint for one-per-user actions (`UNIQUE (coupon_id, user_id)`), and treat the duplicate-key error as "already redeemed".
- An idempotency key for payment-like requests, stored with a unique constraint.
- Redis counters: `DECRBY`/`INCRBY` and check the result, or a Lua script; never GET then SET.

## Verify
Send the same request 30 times concurrently (a test that starts the requests behind one barrier, or `xargs -P 30 curl ...` against a test environment) and check that exactly one succeeds and the balance or count moved once.

## Route review record
`"concurrency": "safe" | "race" | "n/a" | "unknown"` with `"concurrency_evidence": "file:line"` of the atomic update, lock, constraint or the unguarded read-then-write. A `race` makes the row's verdict `race-condition` unless a worse problem applies.
