# Run 6 — architecture recon + prior-run summary

Date: 2026-11-25. Target: mod_authn_totp @ a65f4ce (post run-5 fixes).

## What this run is

Verification run + two targeted new-surface hunts, per operator request:

1. Verify all 24 prior findings (runs 1–5) are actually fixed.
2. Hunt the token injection / interception attack surface.
3. Hunt the forged-token / header-derived buffer-overflow surface.

## Application

Apache httpd loadable module: TOTP authn provider ("totp") + optional
AND-combined second factor (MFA via mod_auth_form). Two C files:
`mod_authn_totp.c` (Apache-coupled) + `totp_core.c` (APR-only pure logic,
unit-tested). Generated provisioning script `cmake/provision-totp-user.pl.in`.

Comparable: mod_authn_google_authenticator (upstream of this fork's lineage),
other TOTP httpd modules, and generic "keep the session server-side"
authn designs (the socache-side-session shape mirrors mod_auth_form's
SessionCache pattern).

## Trust boundaries

- **Network attacker**: headers (Authorization Basic via mod_auth_basic,
  Cookie via mod_session, Content-Type read directly), POST body (MFA form
  via ap_parse_form_data over the module's body-cache filter).
- **Local unprivileged user**: state/token dirs (root-owned 0640 by default),
  provisioning script filesystem races, log readability, /proc cmdline.
- **Operator**: token-file content, httpd.conf, provisioning runs.
- **Session store**: ap_socache (default shmcb) — module is the only writer
  ("totp-sess" instance, key = 128-bit CSPRNG base32 sid; cookie carries only
  the sid under `<AuthName>-tot-session-id`).

## Key data flows

1. **Basic login**: Authorization user:6-digit-code (or 8-digit scratch) →
   username charset gate (mode-dependent) → tokenDir read →
   apply_defaults (server floor) → rate-limit file check → TOTP window walk
   (or scratch match + permanent consume) → mark_code_invalid under .lock →
   mint token (base64(ts) + "." + base64(HMAC)) → set_session_auth stores
   `user|code|token` in socache under fresh sid, cookie gets sid only.
2. **Session resume**: cookie sid → socache retrieve (4096 cap, fail on
   full) → deserialize `user|password|token` → re-validate username/password
   charset → recompute HMAC with the resumed section's secret →
   ct_memcmp → wall-clock expiry (token_is_expired) → `.codes` state
   re-verify (verify_totp_code) → MFA: re-read `<AuthName>-pw` session entry
   → provider re-check → r->user set → OK.
3. **MFA login**: POST body snapshot filter caches ≤ mfa_form_size bytes
   (default 8192, configtest-capped ≤ 1 MB) → replayed to
   ap_parse_form_data → both form fields required → provider AND-walk.
4. **Provisioning**: root-run Perl script, exclusive-create temp files with
   urandom suffixes, symlink refusal, owner/perm validation, secrets via
   env/file/stdin only.

## Prior runs summary (what Phase 2 agents were told to skip)

- **run-1 (10 findings)**: D-flight fixes landed (D1 file locking; D2
  wall-clock session expiry; D3 server defaults 5/300 + disallow-reuse-on;
  D4 permanent scratch consumption; D5 log redaction / DEBUG_TOTP_AUTH
  removed; D6 server-side socache session; D7 ct_memcmp + post-verify
  r->user; F8/F10).
- **run-2 (3)**: E1 config-parser NULL guards; E2 scratch consume made
  single+atomic; E3 Docker test secret — documented intentional.
- **run-3 (2)**: MFA body-cache cap (413 on overflow); 1-byte NUL overflow
  in get_session_auth (apr_pstrndup + datalen cap).
- **run-4 (0)**: 5 hardening notes landed (FormSize 1 MB configtest bound,
  scratch refactor, bodycache write rv, lock-acquire fail-closed,
  urandom tmp names + state-dir sweep).
- **run-5 (9)**: b32. namespace prefix + parse-time mixed-mode registry;
  provisioning script symlink/QR/argv/RNG/pad/D10 fixes; README migration
  section.

## Verification harness used this run

- Unit: `run_units` exit 0, expected-fail list empty — 39/39 ABTS suites
  green (incl. F1–F8/F10, F1_mode_registry, G10 parser guard, G11 MFA,
  G12 filename-mode).
- Packaging: `prove test/packaging/t/provision.t` — 182/182 PASS (live
  symlink-farm/QR-window/dry-run/argv/D10/RNG/pad repros).
- Integration (privileged env, via it-run-driver.py over the socket):
  `ctest -R ^integration$` — Passed, 86.8 s; all 36 `.t` files `ok`
  (r01 scratch reuse, r02 session expiry, r04 debug-secret, r06 lock
  fail-closed, t06 tampered cookie, t09 session replay, t12 rate-limit
  default, t16–t20 MFA login/resume/expiry/body-limit/align, t21
  configtest formsize, t23/t24 filename namespace, t30–t32 sweep).
- Upstream cross-checks read directly from /usr/src/debug/httpd-2.4.67
  (mod_session.c, mod_session_crypto.c, mod_auth_form.c,
  mod_socache_shmcb.c) and apr-1.7.6 (apr_encode.c, apr_strtok.c,
  apr_file_gets).
