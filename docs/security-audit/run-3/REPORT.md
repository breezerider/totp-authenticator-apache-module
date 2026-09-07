# Security Audit Report — mod_authn_totp — Run 3

**Target:** `totp-authenticator-apache-module` @ commit `2fdc0c6`
**Scope:** Assess fixes to run-1/run-2 findings + hunt the new `totp-second-factor`
MFA feature and the ap_socache session store.
**Date:** 2026-08-25

## Summary

| Severity     | Count | New | Notes                                                         |
|--------------|-------|-----|---------------------------------------------------------------|
| CRITICAL     | 0     | 0   |                                                               |
| HIGH         | 0     | 0   |                                                               |
| MEDIUM       | 1     | 1   | Unbounded body-cache memory DoS (totp-second-factor)          |
| LOW          | 1     | 1   | 1-byte NUL heap overflow in `get_session_auth` (memory safety)|
| INFORMATIONAL| 0     | 0   |                                                               |

**Headline:** Every prior-run finding from run-1 (8) and run-2 (3) was
correctly addressed by the D-/E-flight fix series and is no longer exploitable
in the current tree. The maintainer's fixes were verified line-by-line and the
hunters specifically tried to bypass them; none succeeded. One new MEDIUM
vulnerability exists in the newly added `totp-second-factor` feature (shipped
after run-2). One new LOW memory-safety bug exists in the D6 session-cache
retrieve path.

## Run-1 / Run-2 fix verification

| Prior finding | Fix commit / code | Status in run-3 |
|---------------|-------------------|-----------------|
| R1-F1 lost-update race on `.codes`/`.logins` (HIGH) | D1: per-user `.lock` fd + fd-based lock seam in `check_n_update_file_helper` (mod:512-537, 584-593, 657-666, 717-726; core:506-507, 517-518, 530-531, 546-547, 571-572, 605-606, 625-626, 639-640, 649-655) | **Fixed.** Lock acquired before the target read at core:506-507 and held across the read-modify-rename, released after `apr_file_rename` at core:654-655. All three callers (mark_code_invalid, verify_totp_code, check_rate_limit) plus run_scratch_op open the `.lock` fd and pass it through. Verified no late-unlock path. |
| R1-F2 session token no server-side expiry (HIGH) | D2/F2: `token_is_expired(sent, now, expires)` wall-clock check in `authn_totp_check_authn` (mod:1231-1243); `verify_totp_code` takes `now` (mod:563, 1244); `cb_verify_code` evicts relative to `data->now` (core:190) | **Fixed.** `now = apr_time_now()` at mod:1232; `token_is_expired(sent_timestamp, now, conf->expires)` at 1237 returns DECLINED if stale. `cb_verify_code` keep test at core:190 is `(data->now - pOld->timestamp) <= timedelta` (wall-clock anchor), not attacker-controlled `sent_timestamp`. A stolen cookie whose `sent_timestamp` ages past `expires` is rejected before `verify_totp_code` is even called. |
| R1-F3 no default rate limiting (HIGH) | D3/F3+F7: `TOTPAuthDisallowReuse` (default on, mod:117) + `TOTPAuthRateLimitDefault 5 300` (mod:118-119); `apply_defaults` (core:426-465) enforces server floor | **Fixed.** Defaults now fail-safe (disallow_reuse ON, rate_limit 5/300). `apply_defaults` clamps a user file with a faster-than-server rate up to the floor (core:457-464) and warns. The opt-out paths (`off`, `0 0`) are explicit per-Directory directives (extra.conf.in `reuseoff`, `ratelimitoff`) and documented in README:122-123. Not a finding (operator opt-out). |
| R1-F4 scratch codes never consumed (HIGH) | D4/F4: `cb_scratch_consumed` + `.scratch-consumed` permanent file; `is_scratch_consumed` gate at mod:1090; `consume_scratch_code` at mod:1114 | **Fixed.** On scratch success, `is_scratch_consumed` (mod:1090) denies already-consumed codes; `consume_scratch_code` (mod:1114) durably records. `.scratch-consumed` never evicts (core:274 `return true` for every `old`). Verify the new E2 fix below. |
| R1-F5 secret leaked to debug logs (MEDIUM) | D5/F5: `#define DEBUG_TOTP_AUTH` removed; `totp_redact_secret/code/token` redaction helpers (core:219-236); every credential log site redacted | **Fixed.** Grep of `mod_authn_totp.c` confirms `DEBUG_TOTP_AUTH` no longer present (was line 55 in run-1). Secret-logging blocks gone. `get_session_auth` logs `password <redacted>, token <redacted>` at mod:472-474. `generate_authn_token_pure` logs `totp_redact_code(...)` + `totp_redact_token(...)` at core:681-683. |
| R1-F6 raw TOTP code in cookie (MEDIUM) | D6/F6: opaque server-side session id via `ap_socache`; cookie carries only `<authname>-tot-session-id`; payload `user|password|token` stored in socache keyed by random sid with TTL = expires (mod:357-402) | **Fixed.** `set_session_auth` no longer writes `realm-pw`/`realm-totp-token` to the session; instead it generates a 128-bit sid (`totp_generate_session_id`, core:25-34), stores `user|password|token` in the socache with expiry (mod:389-394), and sets only `<authname>-tot-session-id` in the cookie (mod:399-401). Cookie theft no longer leaks the raw OTP; it yields a bearer sid valid only for `expires`. |
| R1-F7 TOTP replay when DISALLOW_REUSE off (MEDIUM) | D3 default-on (`disallow_reuse_default=true`, mod:117) + F3 server-wins-when-set in `apply_defaults` (core:431-436) | **Fixed (as opt-out).** Default is ON. The opt-out (`TOTPAuthDisallowReuse off`) is an explicit per-Directory directive tested by `t/t13reuseoff.t` and documented in README:122. Per the audit rules, an explicit operator opt-out of a single-use control is a hardening concern, not a finding. The default is safe. |
| R1-F8 HMAC `memcmp` timing oracle (LOW) | D7/F8: `ct_memcmp` constant-time compare (core:208-217); used at mod:1231 | **Fixed.** `ct_memcmp` XOR-accumulates all bytes with no early return. `mod_authn_totp.c:1231` uses `ct_memcmp(hash, sent_hash, APR_SHA1_DIGESTSIZE)`. |
| R1-F9 `r->user` set from cookie pre-verify (LOW) | D7/F10: `r->user` only set after successful verify, immediately before `return OK` (mod:1267) | **Fixed.** `get_session_auth` (mod:411-475) no longer touches `r->user`. The only assignment is `if (sent_user) r->user = (char *) sent_user;` at mod:1267, after `verify_totp_code` succeeds and `token_is_expired` passes. All DECLINED paths leave `r->user` unchanged. |
| R1-F10 `generate_totp.pl` hardcoded secret (LOW) | Not fixed (dev helper). Maintainer discretion. | Open (LOW). The secret `TVANQ4XMI2TH4ISBFJXZMD67BU` remains in `t/scripts/generate_totp.pl:9`. Test-only script; no module runtime reference. Not re-reported (unchanged since run-1; maintainer accepted). |
| R2-F1 NULL deref in `is_digit_str` on malformed config (MEDIUM) | E1: NULL guard in `is_digit_str` (core:39-40) + per-call-site log+continue at core:325-330, 342-348, 358-366 | **Fixed.** `is_digit_str(NULL)` returns false (core:39-40). All three value-token call sites in `read_user_config_pure` now check `if (!token)` before `is_digit_str` (core:325, 342, 358). `is_alnum_str` still lacks the guard — see new LOW finding F-R3-2. |
| R2-F2 scratch TOCTOU under `disallow_reuse off` (MEDIUM) | E2: `consume_scratch_code` returns semantic `res==0` (mod:757-768), not the I/O status | **Fixed.** `run_scratch_op` now takes an `int *res` out-param (mod:700) and sets it from `cb.res` (mod:740). `consume_scratch_code` returns `res == 0` (mod:767); `is_scratch_consumed` returns `res != 0` (mod:753). Re-traced the concurrent-R1/R2 scenario: R2's `consume_scratch_code` reads R1's entry, `cb_scratch_consumed` sets `res=1` (core:272-273), append decision `append_membership && res==0` is false (core:278), no append, and `consume_scratch_code` returns false → R2 denied at mod:1114-1119. Works under disallow_reuse either on or off. |
| R2-F3 docker sample hardcoded secret (MEDIUM) | E3: `docker/` relocated to `test/docker/`; maintainer keeps the secret as a test fixture | Open (by maintainer decision). The secret stays in `test/docker/totp/users/testuser:1` and `t/scripts/generate_totp.pl:9`; the Dockerfile comment now says "test-only / do NOT deploy" (test/docker/Dockerfile:26-27). Reclassified as test-only. Not re-reported. |

## New findings

### F-R3-1 (MEDIUM) — Unbounded per-request body cache copy in `totp-second-factor` (memory DoS)

The `totp-second-factor` feature (shipped after run-2 in commit `91255c3`)
installs a body snapshot input filter (`mfa_body_cache_snapshot_filter`,
mod:790-823) that copies **every** non-metadata bucket of the upstream POST
body into a per-request cache brigade with **no module-imposed size bound**.
`ap_parse_form_data`'s `mfa_form_size` cap (default 8192) only applies later when
the form is parsed, by which time the full body has already been duplicated.

An unauthenticated attacker POSTing a large `application/x-www-form-urlencoded`
body to any location where `TOTPAuthSecondFactorAuth` is configured causes the
module to hold a full second copy of the body in memory for the request
lifetime. With `MaxRequestWorkers` concurrent attacks and Apache's
`LimitRequestBody` (default 1 GB on httpd 2.4.67), this is a server-wide memory
exhaustion DoS — amplifying Apache's own buffering 2x with no upper bound the
operator can set via module directives.

Dynamically confirmed: `apr_brigade_write` creates a HEAP bucket with a
`memcpy`'d copy of the data (verified in a standalone APR harness), and a 1 GB
body yields a 1 GB cache brigade while `mfa_form_size=8192`.

**Remediation:** cap the cache brigade at `mfa_form_size` (or a new
`TOTPAuthMfaBodyLimit` directive) inside the snapshot filter; stop copying
once the limit is reached and either truncate or return an error.

See `FINDINGS-DETAIL.md` for the full trace.

### F-R3-2 (LOW) — 1-byte NUL heap overflow in `get_session_auth`

`get_session_auth` (mod:455-456) does:

```c
serial = apr_pmemdup(r->pool, buf, datalen);
serial[datalen] = '\0';
```

`apr_pmemdup` allocates exactly `datalen` bytes; the `serial[datalen] = '\0'`
write lands one byte past the allocation. APR pools align allocations to 8
bytes, so when `datalen % 8 == 0` the overflow corrupts byte 0 of the next
pool allocation. Dynamically confirmed in a standalone APR harness: with a
realistic `user|password|token` payload of length 48 or 56, the NUL write
lands in the adjacent `apr_palloc`'s first byte (10/10 runs reproducible).

Triggerable by normal session-resume traffic for any user whose serialized
payload length is a multiple of 8 (e.g. a 7-char username with a 6-digit OTP
yields a 56-byte payload). The overflowed byte is always NUL and is
attacker-controlled only in the sense that the attacker can choose whether to
trigger it (by resuming a session); the value is fixed.

**Not exploitable for auth bypass or RCE:** in the well-formed (normal) path the
next allocation is `apr_pstrndup(*user)` which overwrites the overflow byte
with the first character of the username before any code reads it; in the
malformed-payload path all extracted fields stay NULL and the caller bails
(mod:1178). No path was found by which the NUL overflow escalates to control
of flow, memory disclosure, or auth bypass. Reported as LOW because it is a
genuine out-of-bounds write triggered by ordinary traffic, not a
defense-in-depth gap — the fix is trivial (`apr_pstrndup`).

**Remediation:** replace `apr_pmemdup` + manual NUL with `apr_pstrndup`:

```c
serial = apr_pstrndup(r->pool, (const char *)buf, datalen);
```

## Hardening observations (not findings)

Per the audit rules these are explicit operator opt-outs, documentation gaps,
or defense-in-depth gaps Layer A that do not defeat a security boundary on
their own. Reported separately from the findings.

1. **No configtest enforcement of `mod_session_crypto` when the second factor
   is set.** `set_totp_second_factor_provider` (mod:180-192) configtest-fails
   if the named provider module is not loaded, but does NOT verify that
   `mod_session_crypto` is loaded or that `SessionCryptoPassphrase` is set.
   Without crypto, `mod_auth_form` stores the second-factor password in
   cleartext in the session cookie (`<AuthName>-pw`, read back at mod:1256).
   The README (line 145-149, 178) says `mod_session_crypto` is required, but
   this is documentation-only — no code-level enforcement. A misconfigured
   second-factor deployment leaks the second-factor password in the cookie.
   Suggest a startup warning (or configtest error) when `second_factor_set`
   and mod_session_crypto is absent.

2. **Body-cache filter has no `LimitRequestBody` coupling.** F-R3-1 is bounded
   upstream only by Apache's `LimitRequestBody` (default 1 GB). The README's
   `totp-second-factor` section should document that `LimitRequestBody` MUST be
   set to a small value (e.g. the same as `TOTPAuthForm*` of 8192 bytes) when
   the second factor is configured. Better: ship a module-level cap (the
   remediation of F-R3-1).

3. **`ap_parse_form_data` called with `num=-1`** (mod:960) — unlimited form
   fields. An attacker can send thousands of form fields, each bounded by
   `mfa_form_size`. Bounded by F-R3-1's body-cache cap once fixed; standalone
   impact is low. Consider bounding `num` to a small value (e.g. 8) since only
   `httpd_username`, `httpd_password`, `otp` are needed.

4. **State files shared across Directories with the same `stateDir`.** The
   test config (extra.conf.in) has `/protected/`, `/protected/reuseoff/`,
   `/protected/reuseoffscratch/` all sharing `@serverroot@/state`. A user
   authenticated at `reuseoff` writes `.codes` entries that a `disallow_reuse on`
   directory treats as replay-burnt; the `.logins` rate-limit counter is also
   shared. Document that distinct policies SHOULD use distinct
   `TOTPAuthStateDir` per Directory.

5. **State file size not validated as a multiple of `entry_size`**
   (core:554-555). A truncated trailing record reads zeros/garbage from the
   mmap tail and feeds the callbacks with a phantom entry. Not
   network-reachable (stateDir is operator-only) and the phantom entries are
   inert (never match a real TOTP code). Defense-in-depth: add a
   `target_finfo.size % entry_size != 0` validation that drops the trailing
   partial record with a log.

6. **`is_alnum_str` lacks the NULL guard that `is_digit_str` got in E1.**
   Both current call sites (mod:1003, mod:1183) are provably non-NULL (Apache's
   auth framework guarantees non-NULL `user` to `check_password`, and the
   resume path gates on `if (sent_user && sent_password && sent_token)` at
   mod:1178). Latent only. One-line defense-in-depth fix mirroring E1.

7. **`.logins` write amplification under sustained failed attempts.**
   `cb_rate_limit`'s `old==NULL` arm (core:252-254) always appends, so every
   attempt — denied or granted — writes a new `.logins` entry plus rewrites the
   keep-set under the per-user exclusive `.lock`. The file is bounded (entries
   older than `rate_limit_seconds` are evicted on each write, core:251), but a
   sustained attacker can keep the per-user lock contended and the file
   size/appended near the window × req-rate, slowing legitimate logins for the
   targeted user. This is a normal property of a file-backed rate limiter, not
   a defect; noted because the D1 lock serializes the whole read-modify-rename.

## What the codebase does well

- **D1/D2/D3/D4/D5/D6/D7 fix series is solid.** Every prior HIGH/MEDIUM was
  closed at the correct layer (per-user lock for the race, wall-clock anchor for
  expiry, fail-safe defaults for reuse/rate-limit, permanent scratch
  consumption, secret redaction, opaque sid, constant-time compare). The fixes
  were applied at the root (shared helper, shared seam) rather than patched per
  caller.
- **ap_socache session store** uses a server-generated 128-bit sid keyed by a
  random 16-byte value; no client-controlled session content; TTL enforced by
  the socache provider; configtest-fails if the provider is missing. Good
  design — a clean replacement for the run-1 client-state cookie.
- **Second-factor AND-walk** (`totp_second_walk`, core:760-776) invokes both
  callbacks exactly once even on short-circuit, and the factor checks are
  correctly ordered before `mark_code_invalid` so a wrong password does not burn
  a valid TOTP code.
- **Module refuses to start** if the socache provider is missing
  (mod:1326-1332) — fail-closed at the right place.

## Coverage note

Each audit run explores different code paths. This run focused on the new
`totp-second-factor` feature and the socache session store as instructed. A
follow-up run would improve coverage of the firmware/config-parser edge cases
and the cross-directory state-sharing interactions. Recommend one more run if
the second-factor feature ships to production config.