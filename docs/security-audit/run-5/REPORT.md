# Security Audit Report — run-5

**Target:** `feature/brew-2026-10-30` branch of mod_authn_totp
(diff `12ac8db..5d0b4cb`: user-filename-mode, provision-totp-user CLI,
state-dir-sweep wiring + pconf UAF fix, RNG rejection-sampling fix, refactor)
**Date:** 2026-11-02 · **Auditor:** security-audit skill, 4 parallel Phase-2
hunters + adversarial Phase-3 validation + Phase-6 claim verification.

## Verdict

**3 MEDIUM, 4 LOW, 2 INFORMATIONAL findings.** The three user-flagged focus
areas resolve as: UAF — the branch's fix is correct and complete (dynamically
proven); random sampling — `gen_password`'s rejection-sampling fix is sound,
but `gen_scratch` retains a real, measured modulo bias (negligible impact);
provisioning script for base32 user dirs — correct filename parity (Perl
`b32_encode` ≡ APR `apr_pencode_base32_binary`, username grammar byte-for-byte
identical), but the script's file operations are symlink-unsafe and the
base32 filename mode itself creates a cross-mode aliasing class over shared
directories.

## Findings

| # | Severity | Title |
|---|----------|-------|
| 1 | MEDIUM | Cross-mode user-file aliasing: raw-mode username equal to another user's base32 basename resolves to the same token and state files |
| 2 | MEDIUM | Provisioning script symlink-unsafe file operations + no validation of pre-existing users dir (secret exfiltration, attacker-controlled token file) |
| 3 | MEDIUM | QR PNG world-readable umask window before chmod (secret embedded in image) |
| 4 | LOW | `--dry-run` echoes operator-supplied secret in the printed otpauth URI |
| 5 | LOW | Secrets on argv (`--secret`, `htpasswd -b` password) + PATH-resolved helpers executed by root |
| 6 | LOW | D10 transactionality broken: token written before detectable helper failures; SIGKILL leaves secret-bearing `.tmp.<pid>` debris never swept |
| 7 | LOW | Mode-switch migration: consumed-scratch state not migrated — consumed scratch codes become reusable |
| 8 | INFO | `gen_scratch` modulo bias (measured: values < 94,967,296 over-weighted +0.117%, best-guess advantage 0.12%) — the unbiased-sampling fix covered only `gen_password` |
| 9 | INFO | Script `b32_valid` accepts pad counts ≥7 the module's decoder rejects (fail-closed lockout only) |

Details for MEDIUM findings in `FINDINGS-DETAIL.md`; full structured data in
`findings.json`.

## What the branch gets right (verified, dynamically where possible)

- **The pconf UAF fix (commit a1f00b2) is correct and complete.** The old
  module-static registry (allocated from `cmd->pool`, dangling across every
  `apr_pool_clear(pconf)` config re-read) is replaced by pool userdata on
  `pconf` with `apr_pstrdup`'d keys. Verified against httpd 2.4.67 `main.c`:
  registration pool == post_config's `pconf`; registry re-populated each
  generation; no pconf clear between parse and post_config. A
  reclaim-and-compare harness proved the OLD shape really aliased
  next-generation memory (stale static read gen-2's count), and the new shape
  resets cleanly. No other module static holds pool-lifetime pointers.
- **`httpd -t` / `-S` / `-M` cannot sweep** (my recon lead, refuted against
  real httpd 2.4.67 `main.c`): config-test and dump modes exit via
  `destroy_and_exit_process` before the first `ap_run_post_config`; a second
  `httpd -k start` against a live pidfile exits in `signal_server` before it
  too. The preflight post_config runs with `ap_main_state ==
  AP_SQ_MS_CREATE_PRE_CONFIG`, which the module's `AP_SQ_MS_CREATE_CONFIG`
  gate correctly excludes. The sweep runs exactly once per load (gen 1, COLD).
- **Sweep race consequence is fail-closed** (measured with a 2-process race
  harness: real `check_n_update_file_helper_pure` holding `.lock` + tmp,
  real `totp_sweep_state_dir(COLD)` deleting the tmp mid-critical-section):
  rename fails `APR_ENOENT`, target file byte-intact, request denied, no
  grant, no replay, no state corruption. Residual cold-vs-lingering-children
  windows (graceful-stop pidfile race, crashed parent) are operator-adjacent
  and fail-closed — hardening note only.
- **Orphan match set is safe**: no legitimate file shape in either filename
  mode can match `strstr(".codes.")`/`strstr(".logins.")` (raw basenames are
  alnum; base32 basenames are `[A-Z2-7]`; live suffixes lack the trailing
  dot+char). Empirically confirmed through the real walker.
- **RNG core sound**: `gen_password` rejection sampling is mathematically
  correct (248 = 62×4, every symbol exactly 4 byte preimages, 95.27 bits
  entropy; 4×10⁶-sample chi² 64.4/61 dof); secret/sid/tmp-name generators are
  raw-bytes→encoding with no sampling, hence unbiased by construction.
- **Filename parity**: Perl `b32_encode` output is byte-identical to
  `apr_pencode_base32_binary(APR_ENCODE_NOPADDING)` (RFC vector + sid shape +
  20 random bytes); username validation grammar is byte-for-byte equivalent
  between C `is_valid_username_pure` and Perl `valid_username` (both modes,
  including the leading-dot rule); no traversal possible in either mode;
  `|` excluded so the `user|password|token` session serialization cannot be
  corrupted by any accepted username.
- **Session resume across differently-mode'd directories is fail-closed**
  (live-verified: alias-login cookie → base32 dir = 401, raw dir = 401;
  HMAC is keyed by the secret of the file the RESUME directory resolves).
- **No regressions from the refactor (23d17f8)**: dropped checks are provably
  subsumed by the whitelist; all prior-run fixes (D1–D7, E1–E3, run-3 body
  cap + `apr_pstrndup`) verified present at HEAD; no reverts or commented-out
  checks in branch history.
- **Test/packaging surface clean**: it-run socket accepts only RUN|QUIT with
  a fixed preloaded command (no client-controlled execution); CMake
  interpolated constants are validated (quote/backslash/newline →
  FATAL_ERROR) before `@ONLY` substitution; new fixture secret is the public
  RFC 6238 vector, not a real credential.

## Hardening notes (not findings)

1. `.scratch-consumed.<16hex>` tmp files are never swept (pattern only covers
   `.codes.`/`.logins.`); crash/lock-failure orphans of the scratch path
   accumulate forever. Extend the pattern.
2. `.htaccess`-configured `TOTPAuthStateDir`s are never swept (RUN_MPM skip)
   — documented caveat, same accumulation class.
3. Cold-mode sweep vs lingering old-generation children (graceful-stop
   pidfile window, crashed parent): fail-closed single-request denial;
   mtime-bounding cold mode (e.g. 300s) would eliminate the window.
4. Uninitialized `apr_status_t status` read in the three `!conf->stateDir`
   error-log branches (`mod_authn_totp.c:620, 694, 770`) — pre-existing,
   cosmetic UB, log-only.
5. `provision-totp-user` run as a non-root, non-apache user leaves token
   files the Apache child cannot read → silent per-user lockout (fail-closed
   but confusing); a louder refusal or ownership check would help.
6. `it-run.py:89` unbounded `buf += data` — group-member client can grow
   privileged-process memory (pre-existing, out of branch diff, group-trust
   model).
7. README lacks a mixed-mode warning (see Finding 1 remediation).

## Prior runs (runs 1–4) — status at this branch

All previously reported issues remain fixed at HEAD (verified this run):
run-1 D1–D7 (locking, session expiry, defaults, scratch consumption, log
redaction, socache sid, ct_memcmp), run-2 E1–E3, run-3 body-cache cap +
`apr_pstrndup`. The two maintainer-accepted test-only items (public RFC
vector secret in `test/packaging/totp/users/testuser`, hardcoded secret in
`generate_totp.pl`) remain by documented decision. Run-4 found nothing; this
run re-verified its focus areas stayed clean through the refactor.

## Coverage

Each audit run explores different code paths. This run was scoped to the
branch diff with four hunters (memory-safety/sweep, RNG/provisioning,
filename-mode logic, wildcard). Recommend running the audit again against
the merged result to catch findings this run may have missed — single runs
find roughly half of total vulnerabilities across multiple runs.
