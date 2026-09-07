# Security Audit Report — mod_authn_totp (run-4)

## Executive summary

Fourth audit run of `mod_authn_totp` (Apache TOTP authentication module with
optional MFA second factor). Prior runs (run-1/2/3) found 13 issues; all
shipped fixes were verified to hold. This run focused on the
`totp-second-factor` MFA feature (added in `91255c3`, refined through
`cb4609f`, `f72f88e`, `ebf09e0`, `54e4f61`, `133a33b`) and re-verified the
run-3 fixes against the current tree at `133a33b`.

**No new exploitable vulnerabilities found.** Three hunters targeted the MFA
feature, the ap_socache session store, the three-separate-`.lock` scratch
TOCTOU residual from run-2, the run-3 body-cache cap, and a wildcard sweep.
Every candidate either fails closed, is blocked by upstream gates
(`get_user_config`, `is_alnum_str`, configtest), or requires OS-level
preconditions an unauthenticated remote attacker cannot create. The honest
conclusion is that the D/E fix series and the run-3 fixes closed the real
bugs; the remaining surface is hardening notes.

The run-2 Option B residual (three separate `.lock` acquisitions on the
scratch accept path) is structurally still present, but the
multi-grant it enabled is closed by E2's semantic-return fix, and the
crash-window reuse scenario requires a non-attacker-triggerable crash in a
~5-instruction window. State-file churn under concurrency is the only
observable effect, and only under the explicit `TOTPAuthDisallowReuse off`
opt-out.

## Identified baseline and how this application compares

Comparable: `libpam-google-authenticator`, `mod_authn_otp`, `mod_auth_openidc`.

- `libpam-google-authenticator` holds a single `flock` across the entire
  scratch-code consume; mod_authn_totp splits into three separate
  `.lock` acquisitions. The multi-grant this enabled in run-2 is closed by
  E2; the State-divergence under crash is non-exploitable because the crash
  window is not attacker-triggerable and `disallow_reuse on` (the default)
  independently blocks reuse via the `.codes` entry.
- `mod_auth_openidc` ships placeholder OIDC secrets with rotation notes
  and enrollment-time generation; mod_authn_totp's sample secret in
  `test/docker/totp/users/testuser` is test-only and explicitly marked
  public (run-2 E3 resolution — kept by maintainer decision).
- All three comparables encrypt session data; mod_authn_totp now
  configtest-enforces `mod_session_crypto` when the second factor is set
  (`f72f88e`/`ebf09e0`), closing the prior D6/F6 plaintext-cookie gap for
  MFA deployments.

## Findings table

| Severity | Title | One-line |
|----------|-------|----------|
| (none) | | |

No confirmed findings. Coverage improves with additional runs; recommend
re-running to catch anything this run may miss.

## Hardening notes (NOT findings — defense-in-depth, not exploitable)

### H1 — Fail-open lock acquisition (design weakness, not exploitable)
`mod_authn_totp.c:548-552, 620-624, 693-697, 753-757`

All four state-file wrappers (`mark_code_invalid`, `verify_totp_code`,
`check_rate_limit`, `run_scratch_op`) open `<stateDir>/<user>.lock` with
`APR_FOPEN_CREATE|READ|WRITE`. On open failure, they log `APLOG_ERR` and
continue with `lock_fd = NULL`, which disables all advisory locking in
`check_n_update_file_helper_pure` (every lock/unlock site is guarded by
`if (lock_fd && lock_fn)` at `totp_core.c:506-655`).

This would re-open the run-1 F1 lost-update race (DISALLOW_REUSE bypass,
rate-limit bypass, scratch double-spend). **However**, no unauthenticated
remote attacker can trigger `.lock` open failure:

- `is_alnum_str(user)` (`mod_authn_totp.c:1071`) blocks path-traversal and
  path-length overflow via username injection.
- `get_user_config` (`mod_authn_totp.c:1091`) runs before any wrapper; a
  non-existent user returns `NULL` → `AUTH_USER_NOT_FOUND` at line 1095,
  so the lock-open is never reached for attacker-supplied usernames.
- `APR_FOPEN_CREATE` is non-exclusive; two Apache children opening the same
  `.lock` simultaneously both get a writable fd and `apr_file_lock`
  serializes them correctly (advisory flock).
- OS-level preconditions (disk full, ENOMEM, read-only FS, fd exhaustion,
  hostile permissions on `.lock`) are operator-level, not attacker-level.

A local user with `stateDir` write access could `chmod 000 .lock` or delete
it, denying locks to other requests — but that requires filesystem access
the unauthenticated remote attacker does not have. The fail-open design
should be fail-closed (return `false` / `AUTH_DENIED` if the lock cannot be
acquired) as defense-in-depth, but this is a hardening note, not an
exploitable finding.

### H2 — Stale `rv` on `apr_brigade_write` failure (fail-closed, wrong signal)
`mod_authn_totp.c:870-871`

```c
if (apr_brigade_write(cs->brigade, NULL, NULL, data, len) != APR_SUCCESS)
    return rv;   /* rv is stale APR_SUCCESS from line 829 */
```

On `apr_brigade_write` failure (pool OOM, alloc failure), the filter returns
`APR_SUCCESS` (the stale `rv` from `ap_get_brigade` at line 829) while the
cache is missing that bucket and `cs->cached` was NOT incremented (the
increment at line 872 is after the return). Net effect: the caller sees
success, but the cache is silently truncated. The re-parse later in
`mfa_replay_parse` serves a partial form → `ap_parse_form_data` extracts
fewer pairs → `mfa_pw` / `mfa_otp` come back NULL → `AUTH_DENIED` at line
1052. **Fail-closed on impact** — the attack the user intended fails, no
bypass. The wrong error signal can mislead operators during incident
response. Fix: capture the write status and destroy the brigade on failure,
mirroring the overflow path at lines 864-868.

### H3 — Three-separate-`.lock` scratch TOCTOU residual (run-2 Option B)
`mod_authn_totp.c:1158, 1177, 1182` — `is_scratch_consumed` →
`mark_code_invalid` → `consume_scratch_code`, each opens+ closes `.lock`
independently.

Run-2 R2-F2 had two defects: (2a) `consume_scratch_code` returned I/O status
instead of semantic newly-consumed (closed by E2, `mod_authn_totp.c:792-799`);
(2b) the window between `is_scratch_consumed` returning false and
`consume_scratch_code` running, where another request could pass all three
checks. Run-2 described Option B (single `.lock` across all three
operations) as the stronger fix; it was never taken.

Current state:
- **Multi-grant path closed**: E2's semantic-return fix means a re-consume
  that finds an existing entry returns `false` → caller denies at line
  1182-1187. Verified by tracing: with `disallow_reuse on` (default), the
  `.codes` entry from the first `mark_code_invalid` also independently
  blocks reuse (`cb_check_code` at `totp_core.c:170` increments `res` →
  `mark_code_invalid` returns `false`). With `disallow_reuse off` (explicit
  opt-out), only `consume_scratch_code`'s dedup blocks — and it does.
- **State-file churn**: under `disallow_reuse off` + concurrency, two
  concurrent requests both call `mark_code_invalid`, both write `(T?, S)`
  into `.codes`, neither entry is evicted (the `disallow_reuse` guard at
  `totp_core.c:170` short-circuits false). The file ends with two entries
  for the same scratch code. No security impact (the file is append-only
  here; both entries are within the `expires` window and the second grant
  is denied by `consume_scratch_code`).
- **Crash-window reuse**: if the Apache child dies between
  `mark_code_invalid` (line 1177, `.codes` written) and
  `consume_scratch_code` (line 1182, `.scratch-consumed` not yet written),
  `.codes` has `(T1, S)` but `.scratch-consumed` does NOT. Next request with
  the same S: `is_scratch_consumed` returns false (passes the gate),
  `mark_code_invalid` — under `disallow_reuse on` the `.codes` entry blocks
  reuse (`cb_check_code` increments `res`); under `disallow_reuse off` it
  returns true and `consume_scratch_code` then runs and finds S absent,
  appends, returns true → AUTH_GRANTED. **Reusable once after a crash, only
  under `disallow_reuse off`.**

The crash window is ~5-10 CPU instructions (function-call setup between
line 1177 return and line 1182 entry). It is not attacker-triggerable:
SIGKILL is admin-only, SIGTERM lets httpd finish the current request before
dying, OOM-kill picks a random instruction (probability of landing in a
5-instruction window during a request that executes tens of thousands is
negligible), and no code runs between the two calls that could segfault.
This is a robustness/consistency issue under a non-attacker-triggerable
failure mode, gated behind the explicit `disallow_reuse off` opt-out. Below
the finding bar.

The cleaner fix (ponytail): invert the order to `consume_scratch_code`
BEFORE `mark_code_invalid`. If consume crashes, `.scratch-consumed` has S
→ `is_scratch_consumed` blocks all retries regardless of `disallow_reuse`.
If consume succeeds and mark crashes, `.scratch-consumed` still has S →
retry blocked at line 1158. Reusable only if BOTH crash, a strictly smaller
window than the current "either crashes" window. One-line diff in
`authn_totp_check_password:1177-1188`.

### H4 — `mfa_form_size` no upper bound (fail-closed by C promotion)
`mod_authn_totp.c:212-214, 864-865`

`set_totp_auth_form_size` only rejects `n == 0` and non-digits. `apr_atoi64`
accepts the full int64 range, so `TOTPAuthFormSize 9223372036854775807`
passes configtest. At the filter (line 864-865):
```c
if (cs->cached > conf->mfa_form_size ||
    cs->cached + (apr_off_t) len > conf->mfa_form_size)
```
`cs->cached` is `apr_off_t` (signed int64). `conf->mfa_form_size` is
`apr_size_t` (unsigned int64). The comparison promotes both to unsigned.
When `cs->cached + (apr_off_t)len` overflows the signed `apr_off_t` to
negative, the C usual arithmetic conversions wrap the negative to a huge
unsigned, which is `> conf->mfa_form_size` → cap FIRES (fail-closed),
not bypassed. Verified in a standalone harness: with `form_size = LLONG_MAX`
and `cached = LLONG_MAX - 100`, the sum wraps to
`-9223372036854771813` (signed) = `9223372036854779803` (unsigned), which
is `> form_size` → cap fires.

Bounded above by Apache's own `LimitRequestBody` (default 1 GB) at the
HTTP_IN layer — bodies larger than that never reach the snapshot filter.
Operator-config only (directive is not header-settable). Not exploitable.
Recommend adding `if (n > AP_DEFAULT_LIMIT_REQ_BODY) return "...too large";`
for usability, not security.

### H5 — `apr_brigade_pflatten` preserves NUL bytes (fail-closed)
`mod_authn_totp.c:1041-1044`

Form values flattened via `apr_brigade_pflatten` + manual NUL terminate can
contain embedded NULs (URL-encoded `%00` decodes to NUL). `strlen(mfa_otp)`
at line 1063 stops at the first NUL, so `otp_len` under-counts the real
byte length. `is_digit_str` validates only the prefix `[%00...rest` → the
rest is not checked. `apr_atoi64(otp_src)` also stops at NUL, parsing only
the prefix digits. Net effect: an OTP starting with valid digits + NUL +
arbitrary bytes parses to a truncated integer. The TOTP code comparison at
line 1126 uses the parsed value against the server-generated code. A
mismatch → `AUTH_DENIED`. Fail-closed; no bypass. Worth noting for
robustness but not a finding.

## Positive patterns (what this codebase does well)

These calibrate trust in the audit and show where the maintainer invested:

1. **MFA AND-walk order is correct**: `mfa_second_factor_grants` is checked
   BEFORE `mark_code_invalid` on both the TOTP path (line 1130 before 1135)
   and the scratch path (line 1172 before 1177). The code comments at
   1127-1129 and 1169-1171 explicitly document this: "Checked BEFORE
   invalidating the code so a wrong second-factor password does not burn
   the valid TOTP code for this window." A wrong password factor does NOT
   consume the TOTP/scratch code — the legitimate user can retry without
   waiting for the next window.

2. **Wall-clock session expiry (D2)**: `authn_totp_check_authn` calls
   `apr_time_now()` at line 1300 and `token_is_expired(sent_timestamp, now,
   conf->expires)` at 1305 — never trusts the attacker-controlled
   `sent_timestamp` as the eviction anchor. `verify_totp_code` takes a
   separate `now` parameter; `cb_verify_code` (`totp_core.c:190`) evicts
   relative to wall-clock. The run-1 F2 indefinite-replay bug is closed.

3. **Opaque server-side session (D6)**: cookie carries only the 128-bit
   random sid (`totp_generate_session_id`, `totp_core.c:24-34`); the
   `user|password|token` payload lives in ap_socache keyed by sid, TTL =
   `conf->expires`. The raw TOTP code is no longer in the cookie. The
   run-1 F6 raw-code-in-cookie bug is closed.

4. **Constant-time HMAC compare (D7)**: `ct_memcmp` at line 1299 replaces
   `memcmp`. The run-1 F8 timing oracle is closed.

5. **`r->user` post-verify only (F10/D7)**: `r->user = (char *) sent_user`
   at line 1335 runs only after `verify_totp_code` AND `mfa_second_factor_grants`
   both pass. The run-1 F10 pre-verify-assignment leak is closed.

6. **Secret log hygiene (D5)**: `#define DEBUG_TOTP_AUTH` removed; raw
   secret/code/token logging replaced by `totp_redact_secret` /
   `totp_redact_code` / `totp_redact_token` (`totp_core.c:219-236`).
   The run-1 F5 leak is closed.

7. **Permanent scratch consumption (D4 + E2)**: `.scratch-consumed` file
   with `cb_scratch_consumed` (`totp_core.c:264-279`); `consume_scratch_code`
   returns the semantic `res == 0` result, not I/O status. The run-1 F4 and
   run-2 R2-F2 (2a) bugs are closed.

8. **Server defaults (D3)**: `TOTPAuthDisallowReuse` defaults `on`,
   `TOTPAuthRateLimitDefault 5 300` provides a server floor, `apply_defaults`
   clamps per-user configs. The run-1 F3 / F7 unsafe-default bugs are closed.

9. **Body cache cap (run-3 F-R3-1)**: `mfa_body_cache_snapshot_filter` caps
   the side-cache at `conf->mfa_form_size` per-bucket (lines 864-869),
   destroys the brigade and returns `APR_ENOSPC` → 413 on overflow, re-denies
   subsequent calls via the `!cs->brigade` guard at line 846. The run-3
   unbounded-copy DoS is closed.

10. **Safe deserialize (run-3 F-R3-2)**: `apr_pstrndup` (line 487) replaces
    `apr_pmemdup` + manual NUL; `datalen >= sizeof(buf)` reject (line 480)
    blocks truncation. The run-3 1-byte heap overflow is closed.

11. **Configtest enforcement**: `set_totp_second_factor_provider`
    (`mod_authn_totp.c:189-205`) configtest-fails if the named authn
    provider is unloaded OR if `mod_session_crypto.c` is not loaded. The
    earlier run-3 documentation-only gap is closed mechanistically — you
    cannot enable MFA without encryption in place.

12. **128-bit sid entropy**: `apr_generate_random_bytes(raw, 16)` reads
    `/dev/urandom` on Linux. 128 bits makes brute-force sid guessing
    infeasible (~2^64 expected attempts for collision).

13. **Form-field routing unit-tested**: `G11_second_factor` / `G11_sf_field_routing`
    / `G11_sf_install_gate` suites (`test/test_units.c:1037-1180`)
    exercise the AND-walk with mock providers, configurable field names,
    and the install gate predicate.

## Coverage and prior runs

| Run | Findings | Fix status |
|-----|----------|-----------|
| run-1 | 10 | all fixed (D1-D7, F8/F10, plus LOW hardcoded secrets) |
| run-2 | 3 | E1/E2 fixed, E3 relocated |
| run-3 | 2 | both fixed (f72f88e) |
| **run-4** | **0** | this run; verified prior fixes hold, no new exploitable findings |

Each audit run explores different code paths. No single run finds
everything; the best single run finds roughly half of total vulnerabilities.
Recommend re-running to catch anything this run may miss — though after four
runs covering injection, auth, race, MFA, socache, state machine, creative,
and wildcard angles, the residual surface is small.