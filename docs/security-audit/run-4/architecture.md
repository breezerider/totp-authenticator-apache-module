# Architecture Summary — mod_authn_totp (run-4)

## What this is

Apache httpd loadable module implementing TOTP authentication (Google
Authenticator compatible) + optional AND-combined second factor (MFA).
Two source files: `mod_authn_totp.c` (1463 lines, Apache-facing) and
`totp_core.c` (795 lines, APR-only pure logic). Build: CMake. Tests:
`t/*.t` integration + `test/run_units.c` unit harness.

## What changed since run-3

Run-3 found 2 issues, both fixed in `f72f88e` + `ebf09e0`:

- **F-R3-1 (MEDIUM)** unbounded body cache in `mfa_body_cache_snapshot_filter` — FIXED: per-bucket cap at `conf->mfa_form_size`, overflow → `APR_ENOSPC` → 413, brigade destroyed + NULL'd, re-deny guard on subsequent calls.
- **F-R3-2 (LOW)** 1-byte NUL heap overflow in `get_session_auth` via `apr_pmemdup` + manual NUL — FIXED: `apr_pstrndup` (allocates datalen+1, NUL-terminates internally). `datalen >= sizeof(buf)` reject at line 480.

Additional fixes in the same commit series:
- `TOTPAuthFormSize` directive (default 8192, rejects 0, non-digit).
- `ap_find_linked_module("mod_session_crypto.c")` configtest gate (ebf09e0 .c basename fix).
- `t19mfabodylimit.t` (4 boundary subtests), `t20mfabodyalign.t` (8-byte alignment path guard), `t21configtest-formsize.t` (configtest negative tests).

## Trust model

- Untrusted network inputs: HTTP Basic `user:password`; session cookie sid
  (opaque 128-bit random base32); POST form fields (`httpd_username`,
  `httpd_password`, `otp`) when `TOTPAuthSecondFactorAuth` configured.
- Untrusted file inputs: per-user config under `TOTPAuthTokenDir` (secret +
  WINDOW_SIZE + RATE_LIMIT + DISALLOW_REUSE + scratch codes); state files
  under `TOTPAuthStateDir` (`.codes`, `.logins`, `.scratch-consumed`, `.lock`).
- Privilege: Apache child user; no drop, no sandbox.
- Configtest enforces `mod_session_crypto` loaded when second factor set.

## Key flows

1. `authn_totp_check_password` (line 990) — Basic/form entry. When second
   factor set: install body snapshot filter (`mfa_insert_filter`, line 908),
   parse cached body for `httpd_password`+`otp`, swap `otp_src` to form field,
   validate user (alnum) + OTP (6/8 digits), generate TOTP over window,
   AND-walk `mfa_second_factor_grants` BEFORE `mark_code_invalid` (correct
   order), set session via socache.
2. `authn_totp_check_authn` (line 1218) — session resume. Read sid from cookie,
   retrieve `user|password|token` from socache, `apr_pstrndup` deserialize,
   `ct_memcmp` HMAC, `token_is_expired` wall-clock, `verify_totp_code` with
   `now`, re-read `<AuthName>-pw` from mod_session, re-AND-walk, set r->user
   only on success.
3. `check_n_update_file_helper_pure` (totp_core.c:468) — generic
   read-modify-rename under per-user `.lock` fd; mmap-read target as
   fixed-size records, callback per record (keep/evict), append new, rename.
4. `mfa_body_cache_snapshot_filter` (line 821) — caps side-cache at
   `mfa_form_size`; `mfa_replay_parse` (line 881) serves cache once then EOS.
5. `set_session_auth` (line 385) — generate 128-bit sid, serialize
   `user|password|token`, store in socache with TTL, cookie carries only sid.

## Known-prior findings (do NOT re-report if fixed)

Run-1: lost-update race (D1 fixed), session-no-expiry (D2 fixed), no default
rate limit (D3 fixed), scratch never consumed (D4 fixed), secret log leak
(D5 fixed), raw code in cookie (D6 fixed), TOTP replay when disallow_reuse
off (D3 default-on), memcmp timing (D7 fixed), r->user pre-verify (D7 fixed),
generate_totp.pl hardcoded secret (open LOW), docker secret (relocated to
test/docker).

Run-2: NULL-deref in is_digit_str (E1 fixed), scratch TOCTOU (E2
semantic-return fixed; three-separate-lock Option B NOT taken — residual
under disallow_reuse off + crash only), docker secret (relocated E3).

Run-3: body-cache DoS (f72f88e fixed), 1-byte NUL overflow (f72f88e fixed via
apr_pstrndup).

## Hunt focus for run-4

1. **Lock-open-failure-to-NULL** — all 4 wrappers
   (`mark_code_invalid`, `verify_totp_code`, `check_rate_limit`,
   `run_scratch_op`) fall back to `lock_fd = NULL` on `.lock` open failure,
   continuing WITHOUT locking. If attacker can cause lock-open failure,
   re-opens the run-1 F1 lost-update race. Assess reachability.
2. **Scratch trio three-separate-locks** (run-2 Option B never taken) —
   `is_scratch_consumed` + `mark_code_invalid` + `consume_scratch_code`
   each open+close `.lock` independently. Under disallow_reuse off + crash
   between mark and consume, scratch code reusable once. Narrow.
3. **apr_brigade_write failure path** (line 870-871) — returns stale
   `APR_SUCCESS` instead of write status; cache silently truncated; fail-closed
   (deny) but wrong error signal. Code quality, not security — verify no
   bypass path.
4. **socache session store** — sid entropy (128-bit), key validation,
   deserialization trusts socache (no field validation), retrieve buffer
   sizing, stale/expiry handling.
5. **TOTPAuthFormSize no upper bound** — operator can set huge value; cap
   arithmetic uses signed `apr_off_t` + unsigned `apr_size_t` comparison.
   Verify whether signed overflow enables cap bypass or is fail-closed
   by C promotion rules.
6. **Creative/wildcard** — form field confusion, AuthFormFakeBasicAuth
   interaction, session fixation, cross-module pw field trust, half-modified
   state under I/O failure, MFA + concurrent requests.