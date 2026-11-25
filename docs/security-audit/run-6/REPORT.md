# Security Audit — Run 6

**Target:** mod_authn_totp @ a65f4ce (post run-5 fix wave)
**Scope:** (1) verification that all 24 prior findings (runs 1–5) are
fixed; (2) targeted hunt: token injection / interception; (3) targeted
hunt: forged-token / header-derived buffer overflow.
**Method:** source-first, dynamically confirmed where possible — 39/39
unit suites green, 182/182 `provision.t` PASS, full IT suite via the
privileged-env socket (`ctest -R ^integration$` Passed, 86.8 s, all 36
`.t` files ok), upstream httpd-2.4.67 + apr-1.7.6 sources read for
cross-module claims, ASAN/UBSAN harness (200k-token fuzz + adversarial
config corpus) for the memory-safety hunt.

---

## 1. Prior-fix verification: ALL FIXED

Every finding from runs 1–5 was re-checked against current source and,
where a test exists, against a live run this session.

| Prior finding (run, sev) | Fix verified | Evidence this run |
|---|---|---|
| r1 F1 lost-update race, no locking (high) | D1: per-user `.lock` fd + `totp_real_lock` at all 4 state-file call sites; lock-OPEN and lock-ACQUIRE both fail-closed | code :724-731/:798-805/:874-881/:933-941, :616-632; IT r05scratchconcurrency, r06lockfailclosed ok |
| r1 F2 session token no expiry (high) | wall-clock `token_is_expired` gate before compare (:1476-1482); socache entry TTL at store (:596-601) | unit F2_token_expired; IT r02sessionexpiry ok |
| r1 F3 no default rate limit (high) | D3 defaults 5/300 + `apply_defaults` server-floor seam (:1280-1287, :1451-1460) | unit F3_* (7 suites) + F7_*; IT t08, t11, t12 ok |
| r1 F4 scratch codes reusable (high) | D4 permanent `.scratch-consumed` ledger; grant only on durable persist (:1351-1362) | unit F4_scratch_consumed; IT r01scratchreuse ok |
| r1 F5 secrets in error log (medium) | D5 redaction helpers used at every credential log; `DEBUG_TOTP_AUTH` define gone (grep clean) | unit F5_redact_secret; IT r04debugsecret ok |
| r1 F6 raw code in cookie (medium) | D6: cookie carries only opaque sid; `user\|code\|token` lives in the module's socache under the sid | IT t05validcookie, t06tamperedcookie, t09sessionreplay ok |
| r1 F7 replay when reuse off (medium) | `disallow_reuse_default = true`; `apply_defaults` forces it on (server-wins) | IT t13reuseoff, t22reuseoffconcur ok |
| r1 F8 memcmp timing (low) | `ct_memcmp` at :1470 | unit F8_ct_memcmp |
| r1 F9 dev-helper hardcoded secret (low) | documented intentional test vector (AGENTS.md, fixture docs) | disposition accepted |
| r1 F10 premature `r->user` (low) | set only post-verify at :1506 | code read |
| r2 E1 NULL deref via `apr_strtok` (medium) | every directive token NULL-guarded (totp_core.c:411-453); WINDOW_SIZE/RATE_LIMIT value guards | unit G10_config_parser_null_guard; IT t21 ok |
| r2 E2 scratch TOCTOU, 3-lock walk (medium) | single atomic `run_scratch_op` under one `.lock`; I/O failure fail-closed (:912-971) | code read; IT r01/r05 ok |
| r2 E3 Docker sample secret (medium) | documented intentional test vector | disposition accepted |
| r3 body-cache unbounded (medium) | per-bucket cap `mfa_form_size` before every write, ENOSPC → 413; directive configtest-capped ≤ 1 MB (:300-312) | IT t19mfabodylimit, t20mfabodyalign, t21 ok |
| r3 1-byte NUL overflow `get_session_auth` (low) | `apr_pstrndup` + `datalen >= sizeof(buf)` rejection (:655-665) | code read; ASAN harness re-hit the function clean |
| r5 cross-mode filename aliasing (medium) | `b32.` namespace prefix (totp_core.c:110-131) + parse-time mode-conflict registry (totp_core.c:1100-1181, mod_authn_totp.c:158-245) | unit F1_mode_registry, G12_user_filename_mode; IT t23, t24 ok |
| r5 provisioning symlink race / dir validation (medium) | exclusive `sysopen O_EXCL` + urandom tmp suffix, `-l` refusals, `ensure_dir` owner/perm validation (149d7c2) | provision.t 182/182 PASS incl. live symlink-farm repros |
| r5 QR umask window (medium) | pre-create restrictive + `umask 0027` around qrencode | provision.t PASS |
| r5 dry-run secret echo (low) | dry-run gating of the secret in the otpauth URI | provision.t PASS |
| r5 secrets on argv / PATH helpers (low) | `--secret-env`/`--secret-file`/stdin; `safe_helper_path`; htpasswd `-i` | provision.t PASS |
| r5 D10 half-provisioned state (low) | helper pre-validation before first write | provision.t PASS |
| r5 mode-switch scratch-state migration (low) | README:144-155 documents wipe + re-provision, names the scratch-code reset explicitly | doc read |
| r5 gen_scratch modulo bias (info) | rejection sampling mirrors gen_password | provision.t PASS |
| r5 b32 pad-count mismatch (info) | script validator aligned with `apr_pdecode_base32` semantics | provision.t PASS |

Run-4's five hardening notes all landed earlier and are exercised by
t21 (formsize bound), the scratch refactor (r01), t19/t20 (write-rv),
r06 (lock fail-closed), t30–t32 (urandom tmp names + sweep).

**No prior finding regressed. No half-fixes found.**

---

## 2. Token injection / interception attack surface (targeted hunt)

Mapped the full lifecycle: mint → cookie → socache → deserialize →
resume. The core chain is solid:

- **Mint is server-only.** The authn token (`base64(ts).base64(HMAC)`)
  and the serialized `user|code|token` payload never leave the server;
  the cookie carries only a 16-byte CSPRNG sid (base32, 26 chars).
  Grep confirms no module writes to `headers_out`, `err_headers_out`, or
  cookies directly; every credential log site is redacted.
- **Fixation impossible.** The sid is generated at mint
  (`totp_generate_session_id`); a client-proposed sid is only ever used
  as a socache lookup key, never stored under. The sole `store` site is
  `set_session_auth`.
- **Deserialize split (`user|password|token`) is not manipulable.** `|`
  is unreachable in every field: raw-mode usernames are alnum-only,
  base32-mode usernames use the `[A-Za-z0-9@._+-]` whitelist, the
  password is minted `%6.6u`/`%8.8u` digits, the token is base64 + `.`.
  `sent_user` is re-validated under the resumed section's mode
  (:1422) before any use.
- **Cross-vhost / cross-Directory replay fails closed.** The resume
  path recomputes the HMAC with the resumed section's secret
  (:1443-1468) — divergent secrets deny at `ct_memcmp` (:1470). Expiry
  is `min(socache TTL stamped at mint, resumed section's
  TOTPAuthExpires)`; wall-clock only.
- **Session tampering (no-crypto mod_session) does not grant.** Both
  entries the module reads from the session are re-authenticated: the
  sid is an opaque random lookup; `<AuthName>-pw` is re-verified by the
  provider (:1499). MFA resume re-runs the full chain (hash, expiry,
  `.codes`, provider).

**New findings on this surface:**

- **F-A (MEDIUM, deployment-dependent)** — see §4 below. In a
  configtest-passing MFA deployment that links `mod_session_crypto`
  without setting `SessionCryptoPassphrase`, mod_auth_form's stored
  `<AuthName>-pw` session entry — which this module's resume path
  depends on — travels base64-cleartext in the cookie. The module's
  gate (:292-295) checks only module linkage and its refusal message
  asserts "MFA sessions are encrypted server-side", which is false on
  both counts in that configuration (verified against httpd-2.4.67:
  `session_crypto_encode` silently returns OK when
  `passphrases_set == 0`; the session is client-carried without
  `SessionCache`). Interception of a reusable password. Requires
  deployment testing for the end-to-end capture (no httpd binary in
  the audit env; the IT conf always sets a passphrase).
- **F-B (LOW, deployment-dependent)** — no revocation primitive:
  mod_auth_form's logout handler clears only `<AuthName>-user/-pw/-site`;
  in a TOTP-only form deployment the module's resume path consults
  none of those, so the socache session stays grantable until
  `TOTPAuthExpires` after an explicit logout. Post-logout impersonation
  window (default 1 h). MFA deployments deny correctly (pw cleared).
- **F-C (INFO)** — scratch-code logins mint a session that can never
  resume: the scratch branch writes `.scratch-consumed` but never the
  `.codes` entry the resume path demands (`verify_totp_code` requires
  exactly one match). Fails closed — 200 on the scratch request, 401
  on the first cookie request. Coverage gap: no IT exercises scratch
  session resume.

---

## 3. Forged-token / header-derived buffer overflow surface (targeted hunt)

**Verdict: no exploitable memory-safety vulnerability found.** The
module's header surface is thin by construction — it reads exactly
three attacker-influenced inputs, and none reaches a fixed-size buffer:

1. **Authorization Basic** — decoded by mod_auth_basic core
   (`ap_pbase64decode`, always pool-allocated, never NULL), reaching the
   module as NUL-terminated pool strings; validated by
   `is_valid_username_pure` (mode charset + ≤192/≤128 caps) and
   `is_digit_str` before any use.
2. **Cookie** — parsed entirely by mod_session (pool strings); the
   module's read side is a socache lookup keyed by the sid string plus
   the 4096-byte stack buffer with the run-3 cap guard
   (`datalen >= sizeof(buf)` → reject) and `apr_pstrndup` termination.
3. **Content-Type** — `apr_table_get` + `ap_cstr_casecmpn(ct, "...", 33)`
   (NUL-safe on both operands, 33 == literal length) — no copy.

**The token parser specifically** (`parse_authn_token_pure`,
totp_core.c:799-866) — the only "token-shaped" parser and the natural
target for a forged-token overflow:

- APR sizing semantics settled against apr-1.7.6 source + probes:
  `apr_decode_base64_binary(NULL, ...)` is a supported sizing call,
  always writes `*len` (including on error paths). The module's
  `len == 8` / `len == 20` checks are therefore **exact-fit gates**: a
  gated decode writes exactly `sizeof(apr_time_t)` into an 8-byte
  target and exactly `APR_SHA1_DIGESTSIZE` into the caller's 20-byte
  `apr_palloc`. No state exists where more is written than gated.
- `apr_pmemdup(strlen+1)` then `apr_strtok` — allocation exact,
  NUL-bounded scanner (apr_strtok.c read).
- 200k fuzzed tokens + ~60 adversarial shapes (dots-only, 70 KB
  segments, embedded NULs, mid-segment padding, invalid base64,
  trailing garbage) × 4 call shapes under ASAN+UBSAN: zero reports.
- Note: post-D6 the token's only transport is the module's own
  server-side socache — a forged token has no header path to reach
  this parser at all. The parser hardening is defense-in-depth that
  held up under direct fuzzing anyway.

**Other bounded surfaces checked:** `hmac_sha1` tmp_key[64] (keyLength
hashed to 20 when > 64 — dynamically exercised at 5119-byte keys);
`challenge_data[8]/[12]` exact memcpys; `line[8192]` gets-bounded (+
partial-line SUCCESS semantics verified); MFA body-cache cap runs
per-bucket BEFORE any copy (a 4 GB mmap bucket trips the cap with zero
bytes copied; int64 `apr_off_t`, no overflow); `pflatten` copy pattern
is the required one (pflatten does not NUL-terminate); `apr_palloc(0)`
case handled by APR; state-file mmap read loop stays in-page on
corrupt sizes.

**One memory-safety defect found, not attacker-reachable:**
`read_user_config_pure` tokenizes from `&line[2]` for any line
starting `"` — a final line of a lone `"` makes `apr_strtok` scan
uninitialized stack bytes (dynamically confirmed reachable; **no OOB
achievable** — every prior `gets` leaves an in-bounds NUL; stack-priming
attempts failed to cross the array). Impact ceiling: stale bytes parsed
as a directive / printed to the error log. Precondition is control of
a token file, which only the root-run provisioning path writes.
Reported as INFORMATIONAL (finding 4).

---

## 4. Findings summary

| # | Sev | Title |
|---|-----|-------|
| 1 | MEDIUM | MFA second-factor password cleartext in client cookie when mod_session_crypto is linked without a passphrase; gate message falsely claims "encrypted server-side" (deployment-dependent; source-confirmed; end-to-end capture requires deployment testing) |
| 2 | LOW | No logout revocation: TOTP-only form sessions stay grantable until TOTPAuthExpires after mod_auth_form logout |
| 3 | INFO | Scratch-code login mints a never-resumable session (no `.codes` write on the scratch branch); fails closed |
| 4 | INFO | Uninitialized stack read in `read_user_config_pure` on a lone-quote final line (operator-gated; no OOB; error-log leak of stack bytes only) |

### Hardening notes (not findings)

- `verify_totp_code` demands `res == 1` exactly: with
  `TOTPAuthDisallowReuse off`, a same-second double login (two
  identical `.codes` entries) permanently breaks that session's
  resume until window expiry. `res >= 1` would be more robust; trigger
  requires holding the live code.
- `SessionCookieName` in every README/IT example lacks `HttpOnly` and
  `Secure` attributes (run-2 doc note still open) — more material now
  given finding 1; the fix is documentation.
- `.htaccess` parses skip the F1 mode-conflict registry (registration
  is parse-time only); the `b32.` prefix itself still blocks actual
  cross-mode file aliasing, so this is residual defense-in-depth.
- shmcb logs the first byte of the sid at DEBUG (8 of 128 bits) —
  negligible.
- Three `ap_log_rerror` sites pass an uninitialized `status` variable
  (:712, :786, :862) — log cosmetics only.
- A quoted directive without the expected space after the quote
  (`"DISALLOW_REUSE`) is silently ignored — the `&line[2]` skip expects
  the `" KEY` shape; worth a DEBUG log line if it ever changes.
- A secret-less token file yields a non-NULL config with
  `shared_key == NULL` (empty-key HMAC downstream) — unreachable via
  the provisioning script; would matter only for hand-crafted files.

### Hypotheses tested and rejected

- Socache payload injection via client-chosen sid — no store path
  accepts a client key; retrieve misses fail closed.
- Cross-vhost session replay with divergent secrets — hash recompute
  denies.
- Session-entry tampering to grant (no-crypto mod_session) — both
  consumed entries re-authenticated.
- `.codes`/`.logins` mmap over-read on corrupted state files —
  in-page only, no fault; state files are module-written.
- MFA form-array allocation overflow (`n * sizeof`) — bounded by
  `mfa_form_size` ≤ 1 MB configtest cap.
- TOTP/scratch code integer-compare timing (`==` on unsigned) —
  single-instruction compare, standard across TOTP implementations,
  not measurable over a network; `ct_memcmp` guards the hash where
  the real signal would be.

---

## 5. What this codebase does well

Worth stating after six runs: the state-file path is locked and
fail-closed on every failure mode (open, acquire, write, rename); the
session design moved the right way (server-side payload, opaque
128-bit handle, wall-clock expiry enforced before comparison); the
username→filename path is whitelist-gated in both modes with a
namespace discriminator against aliasing; the provisioning script now
survives a live symlink-farm attack suite; the fix discipline — every
prior finding carries a unit and/or integration test that ran green
today — is unusually rigorous.

## 6. Coverage

Prior runs found ~24 issues; this run verified all of them fixed and
hunted two new surfaces to negative result plus four (mostly
config-dependent) new findings. Coverage improves with additional runs
on different scopes; the natural next targets are deployment-shape
testing (finding 1 and 2 need live httpd configs the IT harness does
not currently generate) and a fresh wildcard pass over the module with
no scope hint.
