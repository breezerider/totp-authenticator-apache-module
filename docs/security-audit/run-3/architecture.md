# Architecture Summary — mod_authn_totp (run-3)

## What changed since run-1/run-2

Run-1 (8 findings) and run-2 (3 findings) audited the pre-refactor single-file
module. The maintainer then shipped a "D-flights" + "E-flights" fix series plus a
new **totp-second-factor** MFA feature. This run audits the current tree at
commit `2fdc0c6`.

Fixes applied (verify they hold, do not re-report unless broken):

- **D1 (F1)** lost-update race — per-user `.lock` fd + fd-based lock seam across
  `check_n_update_file_helper`. Mark_code_invalid / verify_totp_code /
  check_rate_limit / run_scratch_op all acquire the lock.
- **D2 (F2)** session-token no-expiry — `token_is_expired(sent, now, expires)`
  wall-clock check in `authn_totp_check_authn`; `verify_totp_code` takes a
  `now` param; `cb_verify_code` evicts relative to wall-clock.
- **D3 (F3+F7)** unsafe defaults — `TOTPAuthDisallowReuse` (default on),
  `TOTPAuthRateLimitDefault 5 300` server floor; `apply_defaults` clamps.
- **D4 (F4)** scratch reuse — `cb_scratch_consumed` + `.scratch-consumed` file.
- **D5/F5** secret log hygiene — `#define DEBUG_TOTP_AUTH` removed; redaction
  helpers (`totp_redact_secret/code/token`) replace raw secret/code logging.
- **D6/F6** session cookie content — opaque server-side session ID via
  `ap_socache` (provider `shmcb` by default); cookie carries only the sid, data
  lives in socache keyed by sid, TTL = `TOTPAuthExpires`.
- **D7/F8+F10** constant-time HMAC compare (`ct_memcmp`); `r->user` only set
  after successful verify (was set pre-verify in run-1).
- **E1** config-parser NULL-guard in `read_user_config_pure` (run-2 F1).
- **E2** `consume_scratch_code` returns semantic `res==0` not I/O status
  (run-2 F2).
- **E3** `docker/` → `test/docker/` (run-2 F3 — reclassified as test-only, the
  public secret `TVANQ4XMI2TH4ISBFJXZMD67BU` stays by maintainer decision in
  `test/docker/totp/users/testuser` and `t/scripts/generate_totp.pl`).

New surface to hunt (not covered by prior runs):

- **totp-second-factor** (`feat(totp-second-factor): add optional AND-combined
  second-factor authn provider`). `TOTPAuthSecondFactorAuth <provider>`
  AND-combines a named authn provider (e.g. `file`) with TOTP via `AuthType
  form`. Three new directives. Path: mod_auth_form POSTs `httpd_username` +
  `httpd_password` + `otp`; the module installs a body snapshot input filter
  (`mfa_body_cache_snapshot_filter`) because mod_auth_form strips the body,
  caches it on the main request's `request_config`, and re-parses via a
  throwaway replay filter (`mfa_replay_parse`). On session resume, the
  second-factor password is re-read from mod_session's `<AuthName>-pw` key
  (cleartext stored by mod_auth_form in the session cookie) and re-verified
  through the named provider every request.
- **ap_socache-backed session store** (`totp_session_instance`) — new
  server-side state: `(sid) -> user|password|token` with TTL. sid is 16 random
  bytes base32-encoded. Cookie value is just the sid.

## What this is

Apache httpd loadable module implementing TOTP authentication (Google
Authenticator compatible) plus an optional AND-combined second factor. Two
files: `mod_authn_totp.c` (1395 lines, Apache-facing) and `totp_core.c` (795
lines, APR-only pure logic, unit-tested via `test/run_units.c`). Build: CMake.

## Trust model

- Untrusted network inputs: HTTP Basic `user:password`; session cookie sid;
  POST form fields (`httpd_username`, `httpd_password`, `otp`) when
  `TOTPAuthSecondFactorAuth` is set.
- Untrusted file inputs: per-user config under `TOTPAuthTokenDir` (secret +
  WINDOW_SIZE + RATE_LIMIT + DISALLOW_REUSE + scratch codes); state files under
  `TOTPAuthStateDir` (`.codes`, `.logins`, `.scratch-consumed`, `.lock`).
- Privilege: runs as the Apache child user; can read every user's TOTP secret
  and all state. No privilege drop, no sandbox.

## Key flows

1. `authn_totp_check_password` — Basic/form entry. Validates user (alnum) +
  OTP (6/8 digits). Reads user config. Applies server defaults. Rate-limits.
  Generates TOTP code over `window_size`; on match, AND-walks the second
  factor (if set), then `mark_code_invalid`. On success mints a session sid,
  stores `user|password|token` in socache, sets cookie.
2. `authn_totp_check_authn` — session resume. Reads sid from cookie, retrieves
  `user|password|token` from socache, parses token (timestamp+hash), recomputes
  HMAC, `ct_memcmp`, `token_is_expired(now,sent,expires)`, `verify_totp_code`
  (with `now`), re-runs `mfa_second_factor_grants` reading `<AuthName>-pw` from
  session, sets `r->user` only on success.
3. `check_n_update_file_helper_pure` — generic read-modify-rename over a state
  file under a per-user `.lock`; mmap-reads the target as fixed-size records,
  invokes a callback per record for keep/evict, appends new entry, renames.
4. `mfa_body_cache_snapshot_filter` / `mfa_replay_parse` — body side-cache so
  `ap_parse_form_data` can re-parse the POST body after mod_auth_form strips
  it.

## Known-prior findings (do NOT re-report)

Run-1: lost-update race (fixed D1), session-no-expiry (fixed D2), no default
rate limit (fixed D3), scratch never consumed (fixed D4), secret log leak
(fixed D5), raw code in cookie (fixed D6, opaque sid), TOTP replay when
DISALLOW_REUSE off (fixed D3 default-on), memcmp timing (fixed D7 ct_memcmp),
r->user pre-verify (fixed D7 F10), generate_totp.pl hardcoded secret (open,
Low), docker hardcoded secret (moved to test/docker by E3, maintainer keeps).

Run-2: NULL-deref in is_digit_str (fixed E1), scratch TOCTOU under disallow
off (fixed E2 — consume returns res==0), docker secret (relocated E3).

## Hunt focus for run-3

1. **totp-second-factor feature end-to-end** — body cache filter, replay
   filter, form parsing, the `<AuthName>-pw` re-read, the AND-walk, the
   `mfa_otp_already_passed` pass-through, ordering of factor checks vs
   mark_code_invalid, what `password` (the Basic call arg) is in form mode
   (mod_auth_form sets it from `AuthFormPassword` = `httpd_password` — that
   is the *password*, not the OTP; confirm the module's validation of
   `password_len` / `is_digit_str` on the call arg does not incorrectly reject
   or that `otp_src`/`otp_len` correctly override it).
2. **socache session store** — sid entropy, sid length as socache key,
   retrieval buffer sizing (`buf[4096]`, `datalen >= sizeof(buf)` reject),
   serialization/deserialization (`user|password|token` with `strchr('|')`),
   what happens if the socache returns a payload containing `|` in the user
   field (attacker-controlled username is alnum-validated upstream — but the
   socache payload is server-written, so trust boundary is internal; still
   check for truncation/misparse).
3. **state file integrity** — `.codes` / `.logins` file size not validated as a
   multiple of `entry_size`; a corrupt/truncated file is mmap'd and iterated
   as records (prior runs noted this; confirm whether it's exploitable —
   likely a hardening note, but a truncated trailing record could read
   adjacent memory-mapped zeros/garbage and feed `cb_check_code`).
4. **DOS** on the new body cache filter (unbounded body copy? `mfa_form_size`
   caps `ap_parse_form_data` but the snapshot filter copies ALL bytes the
   upstream emits — is there a LimitRequestBody dependency?).
5. **AuthFormFakeBasicAuth** footgun called out in README — verify whether the
   module's resume path could be confused by it.
6. **Creative/business-logic** — scratch consume under crash, second-factor
   password re-use across sessions, socache entry not invalidated on logout,
   sid fixation.

Coverage improves with additional runs; recommend re-running to catch
findings this run may miss.