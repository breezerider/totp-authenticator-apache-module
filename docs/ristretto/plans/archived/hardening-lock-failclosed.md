# hardening-lock-failclosed — Fail-closed on `.lock` open failure in the four state wrappers

## Spec
- Source: idea (security-audit run-4 hardening note H1)
- Flight: audit-hardening-4
- Goal: When `<stateDir>/<user>.lock` open fails in
  `mark_code_invalid`, `verify_totp_code`, `check_rate_limit`, or
  `run_scratch_op`, deny the auth instead of silently continuing with
  no locking (the current `lock_fd = NULL` fallback reopens the run-1
  F1 lost-update race).

## Contract
- Acceptance:
  - [auto] The four wrappers
    (`mark_code_invalid`, `verify_totp_code`, `check_rate_limit`,
    `run_scratch_op`) in `mod_authn_totp.c` return `false` on
    `apr_file_open` failure for the `.lock` file, instead of setting
    `lock_fd = NULL` and continuing. Code-by-inspection (no reachable
    unit-test path: `apr_file_open` failure is OS-level; the unit
    harness is not parametric on it).
  - [auto · IT helper] A request against a user whose
    `<stateDir>/<user>.lock` is unwritable (chmod 0000) returns 401
    (auth denied) rather than 2xx-with-log-noise, and the server logs
    an `APLOG_ERR` line naming the user and the lock-open failure. New
    IT (privileged env, root-chmod of `.lock`); pattern follows the
    D1 IT helper for state-file operations.
  - [auto] `t/t03validtotp.t`, `t/t05validcookie.t`, `t/t09concurrency.t`,
    `t/r05scratchconcurrency.t` (and the existing green IT suite) stay
    green — the fail-closed path is only taken when lock open fails, and
    the existing tests assume writable `.lock` files.
- Provides:
  - The four wrappers change contract from "fail-open + log" to
    "fail-closed + log" on `apr_file_open` failure for `.lock`. The log
    line stays (operator visibility); the operation no longer proceeds
    without a lock.
- Consumes:
  - D1's `lock_fd` + `totp_lock_fn` / `totp_unlock_fn` seam — unchanged;
    the wrappers still open `.lock` and pass `lock_fd` to
    `check_n_update_file_helper_pure`. H1 only changes the failure path
    of `apr_file_open`.
- Decisions:
  - **Fail-closed returns `false`, not `AUTH_DENIED` at the helper
    level; the wrappers' callers already translate `false` to
    `AUTH_DENIED`.** `mark_code_invalid` returns `false` → caller
    `break`s → `AUTH_DENIED`. `verify_totp_code` returns `false` →
    caller DECLINED → 401. `check_rate_limit` returns `false` → caller
    `AUTH_DENIED`. `run_scratch_op` returns `false` →
    `is_scratch_consumed` and `consume_scratch_code` both translate
    to true/false appropriately (false from `run_scratch_op` is the
    D4 fail-closed path). All four paths produce 401. No new return
    signals needed.
  - **Operator-visibility change accepted.** A deployment with a
    transiently-unwritable `stateDir` (full disk, SELinux, container
    overlay fs) goes from "auth still works + log noise" to "auth denied
    + log noise". This is the point of fail-closed; the README already
    documents `stateDir` as needing read+write permission
    (README.md:118). Document additionally: "if `.lock` cannot be
    opened, auth is denied rather than proceeding without locking."
  - **No retry-then-deny path.** `apr_file_open` with
    `APR_FOPEN_CREATE` is idempotent; a transient failure (disk full)
    will keep failing on retry. Retry-and-deny adds latency without
    changing the outcome.
  - **No unit-test for the fail-closed path**, because the unit
    harness calls `check_n_update_file_helper_pure` with `lock_fd
    == NULL` directly and never goes through the wrappers. A unit
    test would need an injection seam for `apr_file_open`, which H1
    explicitly rejected in GRIND as over-engineering for a one-line
    fail-closed edit. IT-only proof.
  - Sibling sweep: D1's `.lock` seam — extended (failure mode
    changed, not the seam). D3's `disallow_reuse` opt-out — orthogonal
    (fail-closed applies under both on and off). D4's `cb_scratch_consumed`
    false from `run_scratch_op` already behaves correctly — H1 changes
    one more reason for `run_scratch_op` to return `false`, which
    `consume_scratch_code`'s caller already denies correctly.
- Units:
  - One-line edit in each of the four wrappers: in the
    `apr_file_open` failure branch, replace `lock_fd = NULL` with the
    wrapper's `return false` (`mark_code_invalid`, `verify_totp_code`,
    `check_rate_limit`, `run_scratch_op`). Keep the existing `APLOG_ERR`
    line; the message stays ("could not open lock file" — the operator
    diagnosis is unchanged).
  - New IT `t/r06lockfailclosed.t` (or subtest in an existing r05/r06):
    as root, `chmod 0000 <stateDir>/<user>.lock` for a fixture user;
    send a valid current TOTP code; assert 401. Restore perms; assert
    the next request succeeds.
  - README troubleshooting note (one paragraph) under the
    `TOTPAuthStateDir` documentation.
- Manual-Checks:
  - deploy · `.lock` open failure produces 401 + APLOG_ERR · production
    stateDir · if `authn_totp` starts returning 401 for users with a
    transiently-unwritable `.lock`, the cause is the new fail-closed
    path; check `chmod`/`chown`/`df` on `stateDir`. Document in README
    troubleshooting.
  - proves · criterion [auto·IT helper] `.lock` open failure returns 401
    instead of 2xx-with-log-noise · privileged env (root for chmod) ·
    `chmod 0000` a fixture user's `.lock`, valid code → expect 401 +
    APLOG_ERR line naming the user.
- Blockers: —

## Evidence

Built exactly to plan. The four state wrappers in `mod_authn_totp.c` now
`return false` on `apr_file_open` failure for the per-user `.lock` file,
replacing the `lock_fd = NULL` fail-open fallback; the `APLOG_ERR` line is
kept (operator visibility), its tail updated to "denying authentication".
Added fixture user `t/conf/lockfail` + `<Directory /protected/lockfail/>` in
`t/conf/extra.conf.in`, `t/htdocs/protected/lockfail/index.html`,
`t/r06lockfailclosed.t` (red-TODO, it-run-socket skip-pending), and README
deploy docs (fail-closed comment under `TOTPAuthStateDir` +
troubleshooting bullet).

### AC-1 [auto, code-by-inspection] — PROVEN
Four wrappers (`mark_code_invalid`, `verify_totp_code`, `check_rate_limit`,
`run_scratch_op`) return `false` instead of `lock_fd = NULL` on
`apr_file_open` failure (mod_authn_totp.c:550, 621, 695, 755). Callers already
translate `false` → `AUTH_DENIED`/`DECLINED` → 401. The
`check_n_update_file_helper_pure` NULL-lock path is deliberately untouched
(unit harness exercises it with `lock_fd == NULL`; out of scope by design).

### AC-2 [auto · IT helper] — PENDING HUMAN
`t/r06lockfailclosed.t` written (red-TODO): chmod-0000 `.lock` → valid code
401 + error-log grep for "could not open lock file" naming `lockfail`;
chmod-restore → 200. Proof needs the live privileged env (real httpd + prefork
MPM + DSO + root chmod) served by the it-run socket, which is down in this
environment. Recorded as pending in the manual-checks entry below.

### AC-3 [auto] — PENDING HUMAN
No behavior change for writable `.lock`; the fail-closed branch is only taken
when lock open fails. Re-confirmation of the existing green IT suite
(`t/t03validtotp.t`, `t/t05validcookie.t`, `t/t09concurrency.t`,
`t/r05scratchconcurrency.t`) rides on the same live IT helper run as AC-2 —
pending human.

### Gate summary
Unit gate untouched: this feature adds no unit suites and changes no
`expected_fail[]`, so exit-0 unit runs are unaffected. The live IT proof
(AC-2/AC-3) is env-gated (privileged it-run socket down here).

### Review verdict
H1 ships as a minimal fail-closed hardening: four one-line
fail-open→fail-closed edits, one red-TODO IT, one fixture user, README docs.
No unit-test seam added for `apr_file_open` (rejected in the plan's GRIND as
over-engineering). Operator-visibility trade-off (401 instead of 2xx +
log noise on a transiently-unwritable stateDir) is the documented, intentional
consequence of fail-closed. AC-1 proven by inspection; AC-2/AC-3 await the
human-run IT via the privileged it-run socket → `needs-human`.

## Approach
- Strategy: the fail-open branch is a four-place pattern, two lines per
  place (`if (status != APR_SUCCESS) { log; lock_fd = NULL; }`). Each
  becomes `if (status != APR_SUCCESS) { log; return false; }`. The
  wrappers all return `bool`; the callers all already translate `false`
  to `AUTH_DENIED` or `DECLINED` (resume). The
  `check_n_update_file_helper_pure` NULL-lock path stays — it is
  exercised by the unit harness with `lock_fd == NULL` deliberately, and
  that's the historical no-lock behavior the unit tests assert against;
  H1 doesn't touch pure-helper semantics.
- Likely touchpoints:
  - `mod_authn_totp.c:543-552` (`mark_code_invalid`)
  - `mod_authn_totp.c:615-624` (`verify_totp_code`)
  - `mod_authn_totp.c:688-697` (`check_rate_limit`)
  - `mod_authn_totp.c:748-757` (`run_scratch_op`)
  - README.md troubleshooting section (`TOTPAuthStateDir` paragraph).
  - `t/r06lockfailclosed.t` (new IT, r-prefix red-TODO style; flips green
    when H1 lands; via IT helper for root chmod access).
- Depends: — (D1 is `done`; H1 only changes its failure branch).
- Parallel-with: hardening-bodycache-write-rv,
  hardening-formsize-upper-bound (independent files). NOT parallel with
  hardening-scratch-refactor: H3 simplifies `run_scratch_op` while H1
  touches its `.lock` failure path — ship H1 first (smaller scope) or
  land both in the same commit if the same `run_scratch_op` body is
  being edited.

status: planned