# Architecture — Run 2 (post-fix state)

## Application

Apache httpd 2.4 shared-object module implementing TOTP (RFC 6238) + scratch-code
authentication via the `AuthBasicProvider totp` interface, plus a server-side
session re-auth path driven by `mod_session`/`mod_session_cookie`.
Comparable: `libpam-google-authenticator` (PAM), `mod_authn_otp`,
`mod_auth_openidc` (session path).

Stack: ANSI C11, APR/APR-util, httpd module API. Built with CMake
(`cmake -S . -B build && cmake --build build` → `build/mod_authn_totp.so`).
Unit suite (ABTS) + Apache::Test integration suite (`t/TEST`).

## Source layout (current, post-fix)

- `mod_authn_totp.c` (1083 lines) — Apache hooks, config directives,
  per-user lock wiring, session (socache) store, scratch-code consume path.
- `totp_core.c` (732 lines) + `totp_core.h` (157 lines) — pure APR-only
  core: HMAC-SHA1, TOTP code gen, base64 token pack/parse, scrub callbacks,
  `check_n_update_file_helper_pure` (the read-modify-rename primitive),
  `apply_defaults`, `token_is_expired`, `ct_memcmp`, redaction,
  `totp_generate_session_id`, `cb_scratch_consumed`.
- `test/test_units.c` (955) + `test/stubs.c` + `test/abts/` — unit harness.
- `t/` — Apache::Test integration suite, plus Perl TOTP cross-check
  (`t/scripts/generate_totp.pl`, `t/lib/TOTP.pm`).
- `docker/` — sample deployment (httpd:2.4.67 base) with a sample user
  `docker/totp/users/testuser` whose secret is
  `TVANQ4XMI2TH4ISBFJXZMD67BU` (hardcoded in `t/scripts/generate_totp.pl:9`
  and `docker/totp/users/testuser:1`).
- `scripts/check-A-standalone.sh`, `test_basic_auth.sh` — ad-hoc smoke
  scripts (the latter still references generate_totp.pl with hardcoded
  user `oleksandr` @ `https://ostrenko.dev`).

## Trust model

- **Actors**: unauthenticated remote HTTP client (Basic auth or session
  cookie path); authenticated user; operator (Apache config + log access).
- **Auth factor**: TOTP-only by default (password field carries the TOTP
  code). No second factor. Scratch codes (8-digit) are the emergency path.
- **Threat surface**: any network client that can reach the protected
  location; operator who can read the error log or the socache backing
  store; anyone who can read the state dir (`*.codes`, `*.logins`,
  `*.scratch-consumed`, `*.lock`).

## Input surfaces

1. **HTTP Basic auth header**: `user:password` decoded by httpd →
   `authn_totp_check_password` (mod_authn_totp.c:722). Password is 6-digit
   TOTP or 8-digit scratch. Validated: `is_alnum_str(user)` (line 740),
   `is_digit_str(password)` (line 748), length 6 or 8 (line 747).
2. **Session cookie**: `get_session_auth` (mod_authn_totp.c:365) reads
   opaque `sid` from the session, then looks up `<sid>` server-side in the
   socache provider. TOTP code + token are deserialized from the socache
   payload. Reachable in `authn_totp_check_authn` (mod_authn_totp.c:871).
3. **Per-user config files** (`<tokenDir>/<user>`): base32 secret, optional
   `DISALLOW_REUSE`, `WINDOW_SIZE`, `RATE_LIMIT`, scratch codes. Parsed by
   `read_user_config_pure` (totp_core.c:281) via `apr_file_gets` + manual
   line parsing. User name is alnum-validated before path construction
   (mod_authn_totp.c:740, 903) — no traversal into the token file path.
4. **State files**: `<stateDir>/<user>.codes`, `<user>.logins`,
   `<user>.scratch-consumed`, `<user>.lock`. Owner is the module (write
   path), but a local attacker with state-dir read access can read and
   tamper (see prior runs' "state dir" notes).
5. **Module directives** (`authn_totp_cmds`, mod_authn_totp.c:159):
   `TOTPAuthTokenDir`, `TOTPAuthStateDir`, `TOTPAuthExpires`,
   `TOTPAuthDisallowReuse`, `TOTPAuthRateLimitDefault`,
   `TOTPAuthSessionCache`.

## Baseline comparables

- **libpam-google-authenticator**: same TOTP/scratch model; historically
  had the same `disallow_reuse`/rate-limit/race issues (CVE-2014-1847-era
  locking). The fix bar here is set to "at least as good as modern
  libpam-google-authenticator".
- **mod_authn_otp**: roughly comparable; uses server-side or shared
  secret; no built-in rate-limit by default either.
- **mod_auth_openidc** (session path): uses signed/encrypted cookies,
  server-side session. The run-2 socache redesign aligns with it.

## Fixes applied between run-1 and run-2 (D1–D7 commits)

These are the run-1 finding fixes; the run-2 hunt verifies they hold AND
hunts the new ground the fixes opened:

- **D1 (run-1 F1, race on .codes/.logins)**: per-user `.lock` fd +
  `apr_file_lock(APR_FLOCK_EXCLUSIVE)` taken in
  `check_n_update_file_helper_pure` (totp_core.c:483) before the target
  read, held across mmap + tmp write + rename, released on all paths.
  Caller (`mark_code_invalid`, `verify_totp_code`, `check_rate_limit`,
  `run_scratch_op`) opens the `.lock` fd and passes it through.
- **D2 (run-1 F2, no server-side expiry)**: `authn_totp_check_authn`
  (mod_authn_totp.c:952) compares
  `token_is_expired(sent_timestamp, now, conf->expires)` before
  `verify_totp_code`; `verify_totp_code` now takes a `now` wall-clock
  param and `cb_verify_code` (totp_core.c:188) anchors eviction to
  `data->now`, not the attacker-supplied `sent_timestamp`.
- **D3 (run-1 F3 + F7, unsafe defaults)**:
  `disallow_reuse_default` defaults to `true` and
  `default_rate_limit_count`/`seconds` default to `5`/`300`
  (mod_authn_totp.c:101–103). `apply_defaults` (totp_core.c:403) enforces
  server-wins-when-set for both, with warning logs and clamps.
- **D4 (run-1 F4, scratch codes never consumed)**: new
  `<stateDir>/<user>.scratch-consumed` permanent file + `cb_scratch_consumed`
  (totp_core.c:262) no-eviction callback; `is_scratch_consumed` is checked
  before accept (mod_authn_totp.c:818); `consume_scratch_code` persists on
  accept and **fail-closes** (mod_authn_totp.c:834 denies if consume I/O
  fails).
- **D5 (run-1 F5, secret logged)**: `totp_redact_secret/code/token`
  (totp_core.c:224-234) replace every credential in log lines with
  `<redacted>`. DEBUG_TOTP_AUTH unconditional `#define` removed (no
  `#define DEBUG_TOTP_AUTH` in current `mod_authn_totp.c`).
- **D6 (run-1 F6, raw code in cookie)**: full redesign. Cookie now carries
  only an opaque random `sid` (`totp_generate_session_id`,
  `apr_generate_random_bytes` → base32, totp_core.c:24). The real payload
  (`user|password|token`) is stored server-side in a `ap_socache` instance
  (`totp_session_instance`, resolved at `post_config`,
  mod_authn_totp.c:999) keyed by `sid`, expiring at `now + conf->expires`.
  `get_session_auth` retrieves + deserializes from the socache.
- **D7 (run-1 F8 + F10)**: `ct_memcmp` (totp_core.c:206) XOR-accumulate
  replaces raw `memcmp` at the HMAC compare (mod_authn_totp.c:951);
  `r->user` assignment moved to after `verify_totp_code` succeeds
  (mod_authn_totp.c:966, guarded by `if (sent_user)`).

## Run-1 findings NOT fixed (carry into run-2 as still-open)

- **Run-1 low F (hardcoded secret)**: `t/scripts/generate_totp.pl:9` and
  `docker/totp/users/testuser:1` still
  `TVANQ4XMI2TH4ISBFJXZMD67BU`. The Docker sample deployment actually
  *deploys* this secret. Not module-runtime, but if an operator uses the
  Docker sample as-is, the secret is public. Re-evaluate severity given
  it's now in a runnable sample deployment, not just a dev script.

## Run-2 focus (new ground the fixes opened + run-1 gaps)

1. **D4 scratch consume ordering**: `mark_code_invalid` writes to
   `<user>.codes` then `is_scratch_consumed` checks + `consume_scratch`
   writes to `<user>.scratch-consumed`. Two separate files, two separate
   `.lock` acquisitions. Is there a window where the scratch code is
   accepted (mark_code_invalid returned true implying the codes file was
   updated) but `consume_scratch_code` fails, leaving the code reusable?
   The fail-close at line 834 returns AUTH_DENIED *after* `mark_code_invalid`
   already wrote — but does that write persist? And `mark_code_invalid`
   with `disallow_reuse off` (the default-unless-server-on case for a
   per-user who set `disallow_reuse off`) makes the `.codes` entry
   transient (evicted after expires), so the scratch code is reusable
   after `TOTPAuthExpires` even though `scratch-consumed` blocks it — is
   there any path where `scratch-consumed` is bypassed?
2. **D1 lock-fallback**: every lock-acquire caller log "continuing
   without lock" on `apr_file_open` failure (e.g. ENOSPC, EACCES,
   read-only mount) — does the module silently degrade to the run-1
   race condition? An attacker who can cause the `.lock` open to fail
   (fill the state-dir filesystem) re-opens the race.
3. **D6 socache**: socache has no inherent authentication; the `sid` is
   the only secret. Is the `sid` truly unguessable (16 bytes CSPRNG)?
   Is there `sid` enumeration / cross-user `sid` reuse? Is the socache
   payload (`user|password|token`) validated on retrieval? Does
   `get_session_auth` trust `datalen` from the socache without an upper
   bound that matches the store cap? The `buf[4096]` + `datalen >=
   sizeof(buf)` guard at mod_authn_totp.c:404 — is the dedup/extraction
   robust against a malformed payload (missing `|`, empty fields, NUL
   injection)?
4. **D2 expiry** boundary: `token_is_expired` is `>` (strict). The
   boundary `(now-sent) == expires` is *not* expired. Is that intended?
   Off-by-one lets a cookie live one extra tick — low impact but check.
   Also: backward wall-clock step (clock rollback, NTP slew) — README
   claims it's safe (re-auth), verify.
5. **D3 `apply_defaults` per-request cost** + race: `apply_defaults` runs
   on the per-dir `totp_config` after `get_user_config`; two concurrent
   requests for the same user mutate the same `totp_user_config` struct
   (cfg fields) — but it's per-request (read fresh each time), so no
   shared state. Confirm no shared mutable state.
6. **D5 redaction completeness**: grep every `ap_log_rerror`/`ap_log_error`
   in the source for any unredacted credential value. The D5 fix touched
   the named lines but new log calls in D2/D4/D6 may leak.
7. **Memory-safety / binary**: `hmac_sha1` stack `tmp_key[64]` indexed by
   `keyLength` (≤64 path); the >64 path reuses `key`/`keyLength` after
   reassignment to `hashed_key`/`APR_SHA1_DIGESTSIZE` — looks fine but
   the `memset(tmp_key + keyLength, 0x36, 64 - keyLength)` when
   `keyLength` can be up to 64 means `64-64=0` (fine) — verify no
   `keyLength > 64` slip. `generate_totp_code` `hash[offset + j]` with
   `offset = hash[19] & 0xF` (0..15) + j (0..3) → max index 18, within 20.
   `check_n_update_file_helper_pure` mmap + `apr_file_write` loop: is
   `entry_size` ever 0 or not a divisor of `target_finfo.size`?
8. **Wildcard**: docker sample secret reuse (above); `test_basic_auth.sh`
   tries to run `generate_totp.pl` from repo root (file moved to
   `t/scripts/`; the script is broken — `DIRNAME=$(dirname $0)` → repo
   root, no `generate_totp.pl` there — silently broken but harmless);
   `t/scripts/generate_totp.pl` is used by the integration suite
   (`t/TEST` setup) — is the secret used to seed a *test fixture* user?
   Cross-reference: `t/conf/testuser` and `t/conf/totpfresh` content.

## Key file:line starting points for hunters

- `mod_authn_totp.c:309 set_session_auth` — socache store + sid cookie.
- `mod_authn_totp.c:365 get_session_auth` — socache retrieve + deserialize.
- `mod_authn_totp.c:441 mark_code_invalid` — `.codes` write path, `.lock` open.
- `mod_authn_totp.c:513 verify_totp_code` — `now` param, `.lock` open.
- `mod_authn_totp.c:585 check_rate_limit` — `.logins` path, early return on
  `rate_limit_count==0` (line 597).
- `mod_authn_totp.c:650 run_scratch_op` — `.scratch-consumed` + `.lock`.
- `mod_authn_totp.c:817 scratch accept path` — `is_scratch_consumed` →
  `mark_code_invalid` → `consume_scratch_code` → fail-close.
- `mod_authn_totp.c:999 authn_totp_post_config` — socache create/init,
  fail-close.
- `mod_authn_totp.c:871 authn_totp_check_authn` — cookie path, expiry,
  verify, r->user.
- `totp_core.c:445 check_n_update_file_helper_pure` — the RMR primitive;
  lock at 483, tmp open at 468, target read at 486, mmap at 517,
  cb loop 531, append 571, rename 621, read-only short-circuit 596,
  scratch-consumed read-only short-circuit 613.
- `totp_core.c:159 cb_check_code`, `:178 cb_verify_code`,
  `:236 cb_rate_limit`, `:262 cb_scratch_consumed`,
  `:403 apply_defaults`, `:201 token_is_expired`, `:206 ct_memcmp`,
  `:24 totp_generate_session_id`, `:224-234 redact_*`.
- `totp_core.c:279 read_user_config_pure` — config file parser.

## Prior-run coverage note

Run-1 found 11 confirmed findings (1 high, 4 medium, 6 low; the race,
expiry, defaults, scratch-consume, secret-log, cookie-code, replay,
memcmp, hardcoded-secret, r->user). D1–D7 address 9 of them.
The hardcoded-secret (run-1 low) is **not** fixed and is now also present
in the runnable Docker sample — re-evaluate. Run-2 hunts the new ground
above and re-validates that the fixes actually close the original
findings (no regression, no incomplete fix).