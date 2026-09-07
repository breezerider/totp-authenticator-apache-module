# Security Audit — Run 2

**Target:** `totp-authenticator-apache-module` — Apache httpd 2.4 TOTP/scratch-code
authentication module (`mod_authn_totp`) + server-side session re-auth path.
**Repo:** `https://github.com/breezerider/totp-authenticator-apache-module` (public)
**Date:** 2026-08-24
**Auditor:** security-audit skill, run-2 (second pass after D1–D7 fixes for run-1)
**Scope:** full source tree — `mod_authn_totp.c` (1083 lines), `totp_core.c` (732),
`totp_core.h` (157), tests, Docker sample, scripts.

## Executive summary

Run-1 found 11 findings; D1–D7 commits fixed 9 of them. **Run-2 confirms all 9
D1–D7 fixes hold** (race, expiry, defaults, scratch-consume, secret-log,
cookie-code, replay, memcmp, `r->user` — all closed in the current source).
The fixes are well-implemented: per-user `apr_file_lock` held across the
read-modify-rename, server-side expiry checked against wall-clock,
`disallow_reuse`/`rate_limit` server defaults with `apply_defaults` clamp
logic, permanent `.scratch-consumed` no-eviction file with fail-closed consume,
full `<redacted>` log hygiene, opaque `sid` + `ap_socache` server-side session
redesign, `ct_memcmp` XOR-accumulate, `r->user` set only after verify.

Run-2 found **3 new findings** the fixes opened or that run-1 missed:

| # | Severity | Title |
|---|----------|-------|
| 1 | medium   | NULL-deref DoS via `apr_strtok`→`is_digit_str` on malformed config lines |
| 2 | medium   | Scratch-code reuse TOCTOU under `TOTPAuthDisallowReuse off` (3 separate `.lock` acquisitions + `consume_scratch_code` returns I/O status, not "newly consumed") |
| 3 | medium   | Hardcoded TOTP secret shipped in runnable Docker sample (`testuser`/`TVANQ4XMI2TH4ISBFJXZMD67BU`) — public-repo clone → auth bypass for the sample's only user |

Plus 1 hardening note (state-file size-multiple validation). No HIGH/CRITICAL.

The codebase's auth core is in much better shape than run-1: the session path
is now server-side, state mutations are locked, defaults are safe, secrets are
redacted, comparisons are constant-time. The remaining findings are a parser
robustness gap (F1), a TOCTOU the scratch-consume redesign introduced (F2),
and a sample-deployment hygiene issue that run-1 underrated because the secret
has since been baked into a runnable container (F3).

## Baseline

**Comparable:** libpam-google-authenticator (PAM, same TOTP/scratch/file-format
heritage), mod_authn_otp, mod_auth_openidc (session path).

- **libpam-google-authenticator**: enforces scratch single-use by rewriting the
  user file; has had its own locking/CVE history. The run-2 scratch TOCTOU
  (F2) is a regression class the project's D4 redesign reintroduced by splitting
  the consume across three lock acquisitions.
- **mod_auth_openidc** sample docker: ships placeholder OIDC secrets with
  explicit rotation notes. The run-2 hardcoded-secret finding (F3) is below
  this norm — the project ships a known TOTP secret with a *consistency*
  comment ("MUST match generate_totp.pl"), not a rotation warning.
- **libpam-google-authenticator**: generates the TOTP secret at enrollment; no
  shipped secret. F3 is below this norm too.

## Findings

### Finding 1 — NULL-deref DoS via `apr_strtok` NULL token (medium)

**File:** `totp_core.c:324, 335, 345` (via `is_digit_str` at `totp_core.c:40`)

`read_user_config_pure` parses per-user config files. After matching a
`" WINDOW_SIZE` / `" RATE_LIMIT` directive, it calls
`token = apr_strtok(NULL, psep, &last)` for the value. If the directive has no
value (e.g. `" WINDOW_SIZE\n`, `" RATE_LIMIT\n`, or `" RATE_LIMIT 5\n` with
the seconds field missing), `apr_strtok` returns NULL. The next line,
`is_digit_str(token)`, dereferences `token` at `totp_core.c:40`
(`for (; *tmp; ++tmp)`) → SIGSEGV. Three crash sites; all reproduced with ASAN
(`SEGV on unknown address 0x000000000000`, `load of null pointer of type
'const char'`).

**Attack:** A malformed user config file in `tokenDir` crashes an Apache child
on every auth attempt for that user. `read_user_config_pure` runs per-request
(no caching) and **before** `check_rate_limit` (mod_authn_totp.c:759 vs :778),
so there is no throttle on the crash. Under prefork MPM with bounded
`MaxRequestWorkers`, repeated requests for the malformed-username crash workers
faster than httpd respawns → server unresponsive.

**Attacker model:**
- **Default single-operator deployment:** operator typo (self-DoS) — low.
- **Multi-tenant self-service** (the libpam-google-authenticator heritage —
  `docs/FILEFORMAT.md:13` says config "kept in `~/.google_authenticator`",
  user-owned): a local user plants a malformed file for any chosen username,
  then triggers unauthenticated remote crashes → medium.

**Fix:** NULL-check `token` before each `is_digit_str` call (3 sites), or guard
inside `is_digit_str` (`if (!val) return false;`).

### Finding 2 — Scratch-code reuse TOCTOU under `TOTPAuthDisallowReuse off` (medium)

**File:** `mod_authn_totp.c:816-859` (scratch accept path) +
`mod_authn_totp.c:710-718` (`consume_scratch_code`) + `totp_core.c:276`
(`cb_scratch_consumed` append decision) + `totp_core.c:168` (`cb_check_code`
disallow_reuse guard).

The scratch accept path makes **three separate `.lock` acquisitions**:
1. `is_scratch_consumed` (line 818) — read-only check of `.scratch-consumed`,
   releases lock.
2. `mark_code_invalid` (line 829) — writes `(timestamp, scratch)` to `.codes`,
   releases lock.
3. `consume_scratch_code` (line 834) — appends to `.scratch-consumed`,
   releases lock.

`consume_scratch_code` returns the I/O status (APR_SUCCESS → true), **not** the
"was it newly consumed" semantic — `run_scratch_op` at mod_authn_totp.c:694-696
returns `true` on `APR_SUCCESS` regardless of `cb.res`. So a re-consume that
finds an existing entry (`res=1`, dedup prevents append, rename of a
byte-identical tmp) returns true.

With `TOTPAuthDisallowReuse off` (a documented, supported opt-out — README:122,
exercised by `t/t13reuseoff.t`), `cb_check_code` (totp_core.c:168) never
increments `res` (guard on `disallow_reuse`), so `mark_code_invalid`'s
secondary defense is disabled. Two (or N) concurrent requests with the same
captured scratch code all pass `is_scratch_consumed` (file empty), all pass
`mark_code_invalid` (disallow_reuse off → no res increment), the first
`consume_scratch_code` appends, the rest find the entry but return true → all N
get AUTH_GRANTED. N unauthorized sessions from one single-use scratch code;
`.scratch-consumed` has one entry.

Scratch codes are single-use **by design independent of `disallow_reuse`**
(README:11, feature 2: "Invalidate codes and scratch codes after use"). The D4
fix was meant to enforce that invariant separately; the three-separate-lock
structure + the I/O-status return value defeat it under the opt-out.

**Lower-likelihood variant (disallow_reuse ON):** a crash between
`mark_code_invalid` (line 829, `.codes` written) and `consume_scratch_code`
(line 834, `.scratch-consumed` empty) leaves state inconsistent. Retry within
`TOTPAuthExpires`: blocked by `cb_check_code` (res++ on the prior entry).
After `TOTPAuthExpires` (default 3600s): `.codes` entry evicted → scratch code
reusable. Crash-induced, low likelihood.

**Fix:** Make `consume_scratch_code` return the semantic `res==0` result, OR
hold a single `.lock` across `is_scratch_consumed` + `mark_code_invalid` +
`consume_scratch_code`.

### Finding 3 — Hardcoded TOTP secret in runnable Docker sample (medium)

**File:** `docker/totp/users/testuser:1` (`TVANQ4XMI2TH4ISBFJXZMD67BU`),
`docker/Dockerfile:26,38`, `docker/totp/site.conf`, `docker/docker-compose.yml`,
`t/scripts/generate_totp.pl:9`.

The project ships a runnable Docker sample (`docker compose up`) whose only
configured user `testuser` has the publicly-known base32 secret
`TVANQ4XMI2TH4ISBFJXZMD67BU` (also in `t/scripts/generate_totp.pl:9`). The
Dockerfile comment at line 26 hardcodes the secret value and says it "MUST
match generate_totp.pl" — a *consistency* instruction, not a rotation warning.
`docker/totp/users/testuser:4` also exposes the scratch code `12345678`.

**Attack:** Clone the public repo → `docker compose up` → run
`perl t/scripts/generate_totp.pl` (or any TOTP tool with the known secret) →
`curl -u testuser:<6-digit-code> http://<host>:8080/protected/` → HTTP 200.
Permanent (no rotation), silent (attacker never logs in themselves; they
generate codes on demand). End-to-end reproduced: live TOTP computed with both
the shipped Perl and an independent Python implementation yields the same
6-digit code; the C core (`totp_core.c:114`) matches by the existing
`t/00-cross-check.t` cross-check.

Run-1 rated this LOW (operator misuse of a dev script). It is now MEDIUM: the
secret is baked into the project's runnable deployment artifact, with a
Dockerfile comment that actively discourages changing it. The README does not
mention Docker (the documented quick-start is CMake + manual Apache config),
so this targets demo/test deployments, not hardened production — but
auth-bypass is auth-bypass, and an operator who points real content at the
scaffold inherits the hole. Below the norm set by mod_auth_openidc (placeholder
secrets + rotation notes) and libpam-google-authenticator (enrollment-time
generation).

**Fix:** Generate the sample secret on first container run, or refuse to start
with the default secret, or add a prominent rotation warning in a new
`docker/README` and on the Dockerfile comment; accept the secret as a build arg
or env var with no usable default.

## Hardening notes (NOT findings)

- **State-file size-multiple validation:** `check_n_update_file_helper_pure`
  iterates `target_mmap->size` stepping by `entry_size` without checking the
  size is a multiple of `entry_size`. A state file truncated to a non-multiple
  length (by an apache-user attacker or filesystem error) reads a partial
  final entry; on Linux mmap zero-fills the remainder of the page so no page
  fault, but the callback receives zero-padded data → incorrect keep/evict
  decision, not memory corruption. Add `if (target_finfo.size % entry_size !=
  0) { log; return error; }` before the mmap loop (totp_core.c:512).
- **Lock-fallback re-opens run-1 race:** every lock-acquire caller
  (`mark_code_invalid`, `verify_totp_code`, `check_rate_limit`,
  `run_scratch_op`) logs "continuing without lock" and proceeds with
  `lock_fd=NULL` if `apr_file_open` of the `.lock` file fails. This silently
  degrades to the run-1 unprotected read-modify-rename. No unauthenticated
  path forces `.lock` open failure, but fail-closed (deny the auth) would be
  safer than the `APLOG_ERR` fallback for security-critical state.
- **Cookie attributes:** the `sid` cookie is emitted by `mod_session_cookie`;
  the module does not document `SessionCookieHttpOnly` / `SessionCookieSecure`.
  The `sid` is opaque (no credential), so JS-readable cookies grant no
  credential exposure — but `HttpOnly`+`Secure` should still be documented in
  the README deployment example.
- **TLS:** the module is transport-agnostic; Basic auth over HTTP leaks the
  TOTP code in the `Authorization` header. README should mandate TLS for any
  non-localhost deployment.
- **TOTP replay under explicit `TOTPAuthDisallowReuse off`:** with the opt-out,
  a captured TOTP code is replayable within its 30s window (`cb_check_code`
  guard at totp_core.c:168 disables the reuse check). This is the documented
  behaviour of the opt-out — not a finding, but operators choosing `off`
  should understand the replay exposure.
- **`TOTPAuthRateLimitDefault 0 0` opt-out:** disables the server rate-limit
  floor; if no per-user `RATE_LIMIT`, the 6-digit code space is brute-forceable
  (run-1 F3 condition). Documented opt-out, not a finding, but should carry a
  warning in the README.

## Positive patterns (what the codebase does well)

Calibrates trust in the findings above:

- **D1 locking is correctly implemented:** the `.lock` fd is separate from the
  mmap-closed target fd, held across the full read-modify-rename, released on
  every exit path (success + both error paths verified by `F1_lock_taken` unit
  test). The fd-based lock seam is unit-tested with acquire/release spies.
- **D2 expiry is wall-clock anchored:** `token_is_expired(sent, now, expires)`
  uses `apr_time_now()` from the caller, not the attacker-supplied
  `sent_timestamp`; `cb_verify_code` uses `data->now` for the eviction delta.
  Boundary `(now-sent) == expires` is valid (strict `>`); intended.
- **D3 defaults are safe:** `disallow_reuse_default=true`,
  `default_rate_limit_count=5/300s`. `apply_defaults` clamps user-set values
  that are faster-than-server up to the floor, with warnings; caps at 5/300
  when server is off and user sets a lax value. 64-bit-safe comparison
  (`F3_rating_limit_clamp_no_overflow` test proves no 32-bit truncation).
- **D4 scratch consume is fail-closed:** if `consume_scratch_code` I/O fails,
  the auth is DENIED (mod_authn_totp.c:834-840) rather than leaving the code
  reusable. `cb_scratch_consumed` no-eviction keeps every consumed code
  forever; dedup prevents file growth; bounded ~160 B/user.
- **D5 redaction is total:** every `APLOG_DEBUG` and `APLOG_ERR` line verified
  individually — no credential (secret, code, token, password) appears in any
  log line. `generate_authn_token_pure` and `parse_authn_token_pure` log via
  `totp_redact_*`; `get_session_auth` logs literal `<redacted>`. The
  unconditional `#define DEBUG_TOTP_AUTH` is gone.
- **D6 session redesign is sound:** `sid` is 16-byte CSPRNG
  (`apr_generate_random_bytes`) → 26-char base32, unguessable. Payload is
  server-side in `ap_socache`; cookie carries only `sid`. HMAC-SHA1(secret,
  code||timestamp) is recomputed at verify and `ct_memcmp`'d — socache-store
  tampering can't forge a valid token without the secret. Cross-realm replay
  blocked by `.codes` lookup using the current directory's `stateDir`.
  `post_config` fails-closed if the socache provider isn't loaded.
- **D7 constant-time + `r->user` placement:** `ct_memcmp` XOR-accumulates
  across all bytes (no early return); `r->user` set only after
  `verify_totp_code` succeeds (mod_authn_totp.c:966, guarded).
- **Input validation:** `is_alnum_str(user)` on both paths before path
  construction; `is_digit_str(password)` + length 6/8 enforced; NUL-byte
  username truncation does not bypass (attacker still needs the truncated-name
  user's code). Path traversal blocked.
- **No command execution, no endpoints, no response bodies, no CORS, no
  redirects** — the module is a pure authn provider. No `eval`/`system`/
  `popen` in the DSO. No `ap_hook_handler`. No tracked `.pem`/`.key`/`.env`.
- **Algorithm correctness:** `t/00-cross-check.t` proves the C TOTP matches the
  Perl generator against RFC 6238 KAT vectors.

## Coverage note

No single audit run finds everything; run-1 + run-2 together cover more ground
than either alone. A third run would weight toward business-logic edges (e.g.,
time-zone skew between TOTP step and `.codes` eviction, socache eviction under
shmcb pressure, operator-config error cases) and deployment testing of the
Docker sample with a real httpd. Recommend a third run if the findings above
are fixed and the codebase shifts again.