# Architecture Summary — mod_authn_totp (run-5, brew branch audit)

## Scope of this run

Audit target: **feature/brew-2026-10-30**, diff `12ac8db..5d0b4cb` (branch vs
main). The branch lands four code changes on top of the run-4-audited module:

1. **user-filename-mode** (`215bf40`) — `TOTPAuthUserFilenameMode raw|base32`
   (OR_AUTHCFG, per-directory, no dir merger). New pure helpers in
   `totp_core.c`: `totp_user_char`, `is_valid_username_pure`,
   `totp_user_filename`, `totp_user_filepath`, suffix constants
   (`TOTP_SUFFIX_*`). Base32 mode: username charset `[A-Za-z0-9@._+-]` ≤128
   raw bytes, no leading dot; filename = RFC4648 base32 (no padding) of the
   username via `apr_pencode_base32_binary`. Raw mode: alnum only ≤192.
   `read_user_config_pure` now takes a prebuilt `config_path` (path building
   moved to caller). All four state-file wrappers in `mod_authn_totp.c`
   (`mark_code_invalid`, `verify_totp_code`, `check_rate_limit`,
   `run_scratch_op`) route through `state_file_paths` / `totp_user_filepath`.
   Username validation in BOTH `authn_totp_check_password` (Basic/form) and
   `authn_totp_check_authn` (session resume) switched from `is_alnum_str` to
   `is_valid_username_pure(user, conf->user_filename_mode)`.
2. **provision-totp-user CLI** (`c27ab23` + `42cdf39`) —
   `cmake/provision-totp-user.pl.in` (500-line Perl template, CMake @ONLY
   substitution of build constants: FILENAME_MODE, DATA_DIR, APACHE_USER/
   GROUP, ISSUER, HTPASSWD_NAME). Generates 20-byte /dev/urandom base32
   secret, optional scratch codes (`--scratch 0..10`), optional htpasswd
   second-factor entry (via `system('htpasswd','-b',...)` list-form), writes
   token file atomically (`$path.tmp.$$` + rename, 0640 root:apache-group,
   `.bak` on --force), optional QR (qrencode). Validation mirrors C: raw
   alnum≤192, base32 charset≤128 no leading dot.
3. **state-dir-sweep wiring + pconf UAF fix** (`a1f00b2`, sweep fn itself
   landed earlier in `3c385f9`) — sweep `totp_sweep_state_dir` walks each
   registered stateDir at post_config, deleting files matching
   `totp_sweep_match_orphan` (substring `.codes.` or `.logins.` + ≥1 char
   after). Mode: COLD (gen ≤1: delete ALL matches regardless of mtime) vs
   GRACEFUL (gen ≥2: delete only mtime >30s old, warn on young). Registry:
   module-static hash (which dangled across pconf clears — the UAF) replaced
   by `totp_state_dir_registry_add/get` — pool userdata on
   `cmd->server->process->pconf`, keys `apr_pstrdup`'d into pconf.
   Registration gated: skipped when `ap_state_query(AP_SQ_MAIN_STATE) ==
   AP_SQ_MS_RUN_MPM` (i.e. .htaccess parses). post_config sweep gated on
   `AP_SQ_MS_CREATE_CONFIG`. Also: tmp-file naming in
   `check_n_update_file_helper_pure` changed from timestamp to 8 random bytes
   hex (`apr_generate_random_bytes` → `apr_pencode_base16_binary`).
4. **refactor** (`23d17f8`) — dropped dead params, single username check.

Build/packaging: `cmake/TotpDistroDefaults.cmake` (TOTP_DATA_DIR=/var/lib/totp,
distro family, apache user/group), `cmake/totp_defaults.h.in`
(`TOTP_DEFAULT_FILENAME_MODE` — same cache var drives module default AND
script default). Tests: unit additions (base32, registry, sweep),
integration t23filename + t30/t31/t32 sweep tests + `SweepServer.pm`,
packaging `provision.t`.

## What this is (unchanged core)

Apache httpd DSO, TOTP authn provider + optional AND-walked second factor.
`mod_authn_totp.c` (~1460 lines) + `totp_core.c` (~1050 lines, APR-pure,
unit-tested via `test/unit/test_units.c` ABTS harness). Session resume via
ap_socache keyed by 128-bit random sid. Per-user `.lock` fd-based locking
across read-modify-rename state updates. Full flows: see run-4
architecture.md (still accurate).

## Trust model

- Untrusted network: Basic `user:password`, form fields, session sid cookie.
- Untrusted local: anything that can write tokenDir/stateDir (operator-owned
  0750 root:apache-group dirs); the provision script runs as ROOT.
- `provision-totp-user` is operator tooling: argv/ENV/PATH inputs, writes
  secrets, chowns to apache user/group.
- Sweep runs at post_config in the PARENT process (root) — deletes files
  matching the orphan pattern in every configured stateDir.

## Prior runs (do NOT re-report; verify fixes still hold)

- Run-1 (10 findings): all fixed D1–D7 except generate_totp.pl hardcoded
  secret (open LOW, test-only by maintainer decision) and Docker sample
  secret (test-only, `test/packaging/totp/users/testuser`).
- Run-2 (3): NULL-deref parser (E1 fixed), scratch TOCTOU (E2 semantic
  return fixed; three-separate-locks residual acknowledged, maintainer
  accepted risk), Docker secret (relocated).
- Run-3 (2): MFA body-cache unbounded copy (fixed — cap at mfa_form_size,
  APR_ENOSPC, present at mod_authn_totp.c:927-951), 1-byte NUL overflow in
  get_session_auth (fixed — apr_pstrndup at :573). NOTE: these fixes exist
  in current source (main cherry-picked equivalents); f72f88e itself is not
  an ancestor but the code is present.
- Run-4 (0 findings): hunted lock-open-fallback, scratch trio, brigade
  failure path, socache store, FormSize overflow — all clean at its state.

## New surface never audited by any prior run (this run's targets)

1. `totp_sweep_state_dir` + `totp_sweep_match_orphan` + registry + the
   post_config wiring (cold/graceful discriminator via
   `ap_state_query(AP_SQ_CONFIG_GEN)`).
2. `provision-totp-user.pl.in` end-to-end (RNG, file ops, ownership, htpasswd
   integration, QR output).
3. Filename-mode helpers + every call site + base32 parity between
   `apr_pencode_base32_binary` and the script's `b32_encode`, and username
   validation parity between C `is_valid_username_pure` and Perl
   `valid_username`.
4. Build defaults / distro packaging wiring (TotpDistroDefaults.cmake,
   totp_defaults.h.in, debian/, check-deb-packaging.sh, deploy scripts).

## Recon leads (candidate hypotheses — verify or refute independently)

- `httpd -t` (configtest) against a LIVE server: fresh process →
  AP_SQ_CONFIG_GEN ≤ 1 → COLD sweep → deletes ALL orphan-pattern-matching
  files in stateDir regardless of mtime while live children may hold those
  tmps mid-auth under `.lock` (between tmp create and rename). Also the
  startup preflight pass does a cold sweep before children exist (safe).
  Question: reachable? what does rename-failure do to auth + reuse state?
- `gen_scratch` in provision script: `unpack('N', urandom(4)) % 100000000`
  — modulo bias (2^32 % 1e8 = 94,967,296) — ~2.4% weight skew, while
  `gen_password` was just fixed to rejection sampling (248 = 62×4). Measure
  real exploitability.
- Mixed filename modes over SHARED tokenDir/stateDir (the integration
  config itself mixes: /protected/filename base32 + others raw, same
  @serverroot@/conf + state): a raw-mode username that equals another
  user's base32 basename aliases to that user's token + state files →
  cross-user secret read / state poisoning. Fixture: base32
  "t23email@example.org" = OQZDGZLNMFUWYQDFPBQW24DMMUXG64TH; a raw user
  literally named "OQZDGZLNMFUWYQDFPBQW24DMMUXG64TH" (alnum, valid in raw
  mode, ≤192) reads that same file in raw-mode Directories.
- `write_atomic` in script: tmp `$path.tmp.$$`, plain `open '>'` (follows
  symlinks, no EXCL), PID-predictable name; dirs created 0750 but
  pre-existing dirs are NOT permission-checked (`ensure_dir` returns early
  if `-e`).
- QR out: qrencode creates PNG under process umask (often 0644) with the
  secret embedded, chmod 0640 happens after — world-read window.
- Match set: `strstr(".codes.")`/`strstr(".logins.")` — live files
  `<user>.codes` (no trailing dot) safe; no module basename can contain
  dots in either mode. Verify no other file shape collides.
- pconf UAF fix correctness: registry on pconf userdata; post_config reads
  same pconf; keys pstrdup'd. Verify no other static/pool-lifetime mistakes
  in the wiring (log shim now branches on log_ctx NULL).

## Build & dynamic confirmation

Repo builds out-of-source into `build/` (already configured):
`cmake --build build -j --target mod_authn_totp`. Unit harness:
`cmake --build build -j --target test_units run_units` then
`ctest --test-dir build -R '^unit$'`. Pure core is APR-only — extract
functions into standalone harnesses easily (see
`test/unit/` for existing ABTS harness). Integration tests need the
privileged it-run socket: `./test/integration/scripts/it-run-driver.py >
test/integration/logs/last-driver.log 2>&1` (capture, don't echo; parse
with grep). Perl available for script-side harnesses.

Coverage improves with additional runs; recommend re-running to catch
findings this run may miss.
