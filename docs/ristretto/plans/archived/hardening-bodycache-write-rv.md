# hardening-bodycache-write-rv — Drop brigade cache on `apr_brigade_write` failure

## Spec
- Source: idea (security-audit run-4 hardening note H2)
- Flight: audit-hardening-4
- Goal: `mfa_body_cache_snapshot_filter` returns the actual
  `apr_brigade_write` status on write failure and drops the cache
  brigade, matching the existing overflow path. The current stale-`rv`
  return masks a truncated cache behind `APR_SUCCESS`, which lets
  `cs->cached` under-count and the cap cross what looks like a fresh
  body with one bucket missing.

## Contract
- Acceptance:
  - [auto] `mfa_body_cache_snapshot_filter` on an
    `apr_brigade_write` failure: destroys the cache brigade
    (`apr_brigade_destroy(cs->brigade); cs->brigade = NULL;` — same as
    the overflow path at `mod_authn_totp.c:864-868`), and returns the
    write's `apr_status_t`, not the stale `ap_get_brigade` `rv`. The
    next filter call re-denies via the `!cs->brigade` guard at line 846.
    Code-by-inspection: the failure path is unreachable without
    pool-exhaustion fault injection (no test path).
  - [auto] Existing MFA IT suite stays green: `t/t16mfaformlogin.t`
    (3 subtests: valid+valid → 2xx; wrong pw → 401; wrong otp → 401),
    `t/t17mfaresume.t` (2 subtests: login → 2xx; resume → 2xx),
    `t/t18mfaeexpiry.t` (2 subtests: pwfirst/otpfirst expiry → 401),
    `t/t19mfabodylimit.t` (4 subtests: cap boundary 200/413/255/256),
    `t/t20mfabodyalign.t` (2 subtests: 8-byte-aligned payload alignusr).
    No regression on any existing MFA test.
- Provides:
  - The MFA body snapshot filter's write-failure path returns the actual
    write status and drops the cache brigade (~7 lines of
    `mod_authn_totp.c` body), mirroring the overflow path; the
    `cs->cached` counter is only incremented on a successful write.
    No signature or public-surface change.
- Consumes:
  - `mfa_body_cache_snapshot_filter` from the totp-second-factor
    feature — extended failure-path handling only.
- Decisions:
  - **Fail-closed already today; H2 only makes the error signal correct.**
    A truncated cache means `ap_parse_form_data` extracts fewer pairs →
    `mfa_pw`/`mfa_otp` are `NULL` → `AUTH_DENIED` at
    `mod_authn_totp.c:1052`. The user sees the same denial before and
    after H2; the difference is that the filter no longer reports a
    truncated-copy as `APR_SUCCESS`. No operator-visibility change.
  - **No new test, no `[human]` criterion.** Pool-exhaustion fault
    injection is unavailable in the unit harness and the IT. The
    change is verified by code inspection and by the existing test
    suite staying green. The GRIND re-evaluation confirmed: H2 is a
    one-line correctness fix with no detectable behaviour change on
    any working path.
  - **Mirrors the existing overflow path.** The cap-overflow path at
    `mod_authn_totp.c:864-868` already destroys the brigade + sets
    NULL + returns `APR_ENOSPC`. H2's write-failure path reuses the
    same destroy-NULL-return pattern (returning the write status
    instead of `APR_ENOSPC`). Consistency with the existing path is
    the design.
  - Sibling sweep: no cross-cutting dimension. The totp-second-factor
    feature's directive gates (`TOTPAuthFormSize`, `mfa_form_size`,
    the `totp_sf_should_install` predicate) are unchanged. The cache
    brigade holder (`struct mfa_body_cache` on the MAIN request's
    `request_config`) is unchanged. The replay filter `mfa_replay_parse`
    is unchanged — the empty/NULL cache path is already guarded.
- Units: — (single one-line edit, no red→green cycle; proven by
  inspection + existing tests staying green).
- Manual-Checks: — (no [human] criteria; no deploy step).
- Blockers: —

## Evidence

Built exactly to plan. `mfa_body_cache_snapshot_filter` in
`mod_authn_totp.c` now captures the `apr_brigade_write` status, and on
non-`APR_SUCCESS` destroys the cache brigade, sets the holder NULL, and
returns the write status — the same destroy-NULL-return pattern as the
cap-overflow path (which returns `APR_ENOSPC`), differing only in the
returned status. `cs->cached` increments only on a successful write. The
stale `return rv;` (always `APR_SUCCESS` on this path) is gone.

### AC-1 [auto, code-by-inspection] — PROVEN
`mod_authn_totp.c:871-877`: `wrv = apr_brigade_write(...)`; on failure
`apr_brigade_destroy(cs->brigade)`, `cs->brigade = NULL`, `return wrv`.
The `!cs->brigade` guard on the next filter call re-denies, exactly as the
plan's contract specified. Static read of the diff; the failure arm is
unreachable without pool-exhaustion fault injection (no test path), per the
plan's decision that verification = inspection + existing suite staying
green.

### AC-2 [auto] — PENDING HUMAN
No behavior change on any working path (write succeeds → identical
`cs->cached += len`; overflow → identical `APR_ENOSPC`). Re-confirmation of
the existing MFA IT suite (`t/t16mfaformlogin.t`, `t/t17mfaresume.t`,
`t/t18mfaeexpiry.t`, `t/t19mfabodylimit.t`, `t/t20mfabodyalign.t`) as the
regression net rides on the live IT helper run (t16-t20), which needs the
privileged it-run env unavailable here — pending human.

### Gate summary
Unit gate untouched: this feature adds no unit suites and changes no
`expected_fail[]`, so exit-0 unit runs are unaffected. The live MFA IT
proof (t16-t20) is env-gated (privileged it-run socket down here).

### Review verdict
H1-sibling one-branch correctness fix, shipped as planned: replace the
stale-`rv` return with the mirrored overflow-path destroy-NULL-return
pattern, `cs->cached` incremented only on success. AC-1 proven by
inspection; AC-2 (existing MFA IT stays green) awaits the human-run live
IT via the privileged it-run socket → `needs-human`.

## Approach
- Strategy: replace `return rv;` at `mod_authn_totp.c:870-871` with the
  mirrored overflow-path pattern: capture the write status, destroy the
  brigade, set it NULL, return the write status. Identical structure to
  lines 864-868 with a different return value. ~3-line edit.
- Likely touchpoints:
  - `mod_authn_totp.c:868-872` — the `apr_brigade_write` call and its
    stale-`rv` return; replace with fail-closed destroy + return the
    write's status.
- Depends: — (totp-second-factor feature is `done`).
- Parallel-with: hardening-lock-failclosed, hardening-formsize-upper-bound,
  hardening-scratch-refactor (independent edits to different functions).

status: planned