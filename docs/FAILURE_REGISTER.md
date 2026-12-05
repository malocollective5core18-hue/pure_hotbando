# HotBando Failure Register

**Baseline:** `1aefdeb` on `master_02`. Findings are evidence-tagged; static source analysis is not a live production reproduction.

## HB-RADIUS-ACCOUNTING-001 — concurrent accounting can over- or under-deduct MB

- **Component:** FreeRADIUS custom Perl accounting → MySQL (`freeradius/perl/hotbando_auth.pl`, `accounting`; schema `radius_usage_sessions`).
- **Affected feature:** Paid/free MB deduction from MikroTik cumulative RADIUS accounting counters.
- **Reproduction evidence:** Source-level concurrency analysis. Before the fix, two accounting handlers could both read the same prior `(input_octets, output_octets)` because the `SELECT` had no row lock. Each could calculate a positive delta, while separate sessions could read and rewrite one user's same old balance. The regression suite now checks the lock queries and tests the shared Perl delta/bucket helpers; no MySQL-backed race was available.
- **Expected result:** Each increase in cumulative octets is deducted once, including concurrent interim/stop packets and concurrent sessions, and balances never become negative.
- **Actual result at the vulnerable boundary:** Delta and balance decisions can be based on stale rows; the absolute balance update is not serialized.
- **Root cause / failure boundary:** FreeRADIUS Perl accounting transaction between loading session counters and writing the session/user rows lacks `SELECT ... FOR UPDATE` locks around both mutable records.
- **User impact:** Balance drift, premature quota exhaustion, or allowance that appears larger than actual usage; can interfere with reliable restoration/enforcement.
- **Fix:** `freeradius/perl/hotbando_auth.pl` locks the session row before computing deltas and the matching user row before calculating bounded arithmetic deductions. DBI raises SQL errors inside the transaction; the handler rolls back and returns `RLM_MODULE_FAIL` with `HB-RADIUS-ACCOUNTING-001` on connection or persistence failure.
- **Regression test:** `tests/radiusAccounting.test.js` runs the production Perl helper for duplicate/out-of-order counters, active capped/unlimited packages, and expired paid package/free-data behavior. It also asserts lock/failure wiring and module packaging. A live MySQL concurrency test remains missing.
- **Verification status:** **Source fix and helper behavior verified; live concurrency, retry behavior, and production occurrence unverified.**

## HB-RADIUS-ACCOUNTING-002 — expired paid bytes mask free allowance deduction

- **Component:** FreeRADIUS custom Perl accounting (`freeradius/perl/hotbando_auth.pl`, `accounting` and `post_auth`).
- **Affected feature:** Ad-earned/free MB used after a paid bundle expires.
- **Reproduction evidence:** Before the fix, `post_auth` authorizes and sends `free_bytes` when the paid package is expired, but `accounting` subtracts any positive `paid_bytes_remaining` first without checking `paid_active`. For a user with expired paid remaining 800 bytes and free bytes 100, an accounting delta of 60 left free bytes at 100 and reduced the expired paid amount instead, despite the router being authorized for the free bucket. The new helper regression test covers exactly this state.
- **Expected result:** Accounting deducts from the same bucket that RADIUS authorized; expired paid bytes remain inactive while free bytes decrease.
- **Actual result before fix:** The returned allowance and persisted deduction could refer to different balance buckets, allowing the authorized free allowance to be presented again.
- **Root cause / failure boundary:** The accounting bucket choice ignored `paid_active`, although the RADIUS post-auth response uses it to select the authorized bucket.
- **User impact:** Free/ad MB could fail to decrease in the application balance while the customer uses the allowance.
- **Fix:** `HotBandoAccounting.split_allowance_delta` only deducts capped paid bytes while a capped paid entitlement is active; otherwise it deducts available free bytes. Active unlimited entitlement does not deduct either byte bucket.
- **Regression test:** Expired package with remaining paid bytes and free bytes; also active capped and active unlimited cases in `tests/radiusAccounting.test.js`.
- **Verification status:** **Perl helper behavior verified; RADIUS runtime reply, accounting, and live customer result unverified.**

## Other investigation leads (not confirmed defects)

1. `controllers/hotspotController.loginUser` can return application login success even when its best-effort MikroTik user update fails. This makes the API response insufficient evidence of a router-authenticated session; whether this creates the reported production symptom depends on the active RouterOS profile and external RADIUS behavior.
2. `controllers/clickpesaWebhookController` and the legacy ClickPesa webhook/status/reconciler paths coexist. No defect in provider behavior has been reproduced; ClickPesa is reported working and is protected.
3. Production handover reports PostgreSQL and repository `DICKSON78/hotbando` at commit `58029608…`; this checkout is `roberttaliguli-byte/hotbando`, declares MySQL, and baseline commit is `1aefdeb`. The actual deployed source/database are not verified.
4. Universal correlation/error IDs are not present in the inspected baseline. This is an observability gap, not a proven cause of customer connectivity failure.

## HB-RADIUS-ACCOUNTING-003 — scheduler re-deducts bytes already charged by RADIUS

- **Component:** FreeRADIUS SQL accounting + Perl accounting + application expiry scheduler (`freeradius/sites-available/hotbando`, `freeradius/sql/mysql/queries.conf`, `freeradius/perl/hotbando_auth.pl`, `utils/expiryScheduler.js`).
- **Affected feature:** Customer byte balance, especially free/ad MB.
- **Reproduction evidence:** The configured `accounting` section executes `sql` then `perl`. On every interim and stop event, Perl deducts the cumulative-counter delta from the user balance. Separately, the old scheduler summed each `user_connection_logs` disconnect row and subtracted its full byte count from `free_bytes` again. Since FreeRADIUS SQL creates that disconnect row before the Perl accounting handler runs, a free-only session could be debited at interim and then debited again at stop by the scheduler. The scheduler could also subtract paid-session traffic from the free bucket. `tests/expirySchedulerAccounting.test.js` now runs the scheduler with a mocked database and asserts it performs no second free-balance debit.
- **Expected result:** One authoritative accounting path updates the balance once, with paid/free bucket selection based on the RADIUS entitlement.
- **Actual result before fix:** The same usage could reduce the balance in the Perl handler and then be deducted again from the stop log by the 60-second application scheduler.
- **Root cause / failure boundary:** RADIUS accounting and `ExpiryScheduler.consumeFreeBytes()` both mutated `users.free_bytes` for the same session bytes.
- **User impact:** Allowance depleted too early, including paid customer traffic incorrectly consuming free MB.
- **Fix:** Removed the duplicate scheduler debit path. RADIUS Perl accounting is the single byte-balance writer; the expiry scheduler continues handling expired package cleanup, ad cleanup, payment reconciliation, and payout processing.
- **Regression test:** `tests/expirySchedulerAccounting.test.js` asserts a scheduler tick never issues the duplicate free-byte balance update.
- **Verification status:** **Mocked scheduler regression and source path verified; live RADIUS/order/timing behavior unverified.**
