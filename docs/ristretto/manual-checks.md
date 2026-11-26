# Manual Checks

## hardening-formsize-upper-bound

No `[human]` manual check — contract `Manual-Checks: —`. The gate is the
configtest rejection, automated inside the live privileged IT suite:

- [ ] **proves** · AC-H4-2 (configtest rejects `TOTPAuthFormSize 1048577` naming the 1 MB bound) · privileged env (real httpd + rebuilt DSO) · new r-prefix subtest in `t/t21configtest-formsize.t` (H4, alongside AC10/AC11); AC10/AC11/E1 must stay green
      ```bash
      ./test/integration/scripts/it-run.py './test/integration/TEST ./test/integration/t21configtest-formsize.t'
      ```
      _criterion:_ subtest `H4: TOTPAuthFormSize > 1 MB rejected` reports "TODO passed" — `configtest()` (rc != 0) output matches `1 MB upper bound \(1048576 bytes\)` with `TOTPAuthFormSize 1048577` under a Location. Flips green when H4 lands.

Steps ristretto can't run itself. Do one, tick its box, then re-run
`/ristretto-pull <ID>` (or `/ristretto-brew`) to verify what was waiting on it.
A `proves` check blocks only its own feature's remaining criteria — never other features.

## A — Module refactor: split + DI log extraction

- [x] **proves** · criterion [human] Manual Basic-auth smoke (valid current code) authenticates against rebuilt module · local machine with Apache + this module installed · install the rebuilt DSO carrying the totp_core refactor, smoke-test a live Basic auth with a valid current TOTP code
      ```bash
      # from repo root; /usr/bin/apxs is the build tool (gate-tools: make)
      sudo make install
      sudo apachectl configtest || sudo apachectl restart   # if configtest fails, invoke: sudo apache2ctl configtest
      # protected directory configured per README: AuthType Basic, AuthBasicProvider totp,
      # TOTPAuthTokenDir / TOTPAuthStateDir pointing at fixtures
      curl -u oleksandr:"$( ./test/integration/scripts/generate_totp.pl )" --connect-timeout 5 \
        http://localhost/protected/ -o /dev/null -s -w '%{http_code}\n'
      ```
      _criterion:_ the refactored module (totp_core split + DI log wrapper) still authenticates a valid current TOTP code end-to-end — expect a 2xx HTTP code; a non-2xx means the split changed behavior.

## B — Test groundwork + unit suite targeting desired behavior

- [x] **proves** · criterion [human] test/integration/TEST starts isolated Apache on configured high port with mod_authn_totp.so loaded, GET /protected/ -> 401, tears down, exits 0 · local env with Apache::Test + a built module DSO · build the module and launch the Perl skeleton against the fixture user
      ```bash
      # from repo root; requires the module built (make) and Apache::Test installed
      make                                # build mod_authn_totp.so
      cd test/integration && ./TEST
      ```
      _criterion:_ `test/integration/TEST` boots an isolated Apache on the high port from test/integration/conf/extra.conf with `mod_authn_totp.so` loaded; `TestSmoke.pm` GETs `/protected/` with no credentials and asserts a 401; Apache tears down; the run exits 0. `test/integration/state/` is empty afterwards (cleanup ran).

- [x] **obsolete** · criterion [human] Throwaway `test/Makefile` fails helpfully when `Apache::Test` is missing, naming the CPAN dist · local env · intentionally run the dep check with Apache::Test uninstalled
      ```bash
      make -C test check-apache-test
      ```
      _criterion:_ when `perl -MApache::Test` fails, the target prints a helpful error message naming the CPAN distribution `Apache-Test` (e.g. "install via `cpan Apache-Test`") and exits non-zero; when present, it reports OK and exits 0.
      > Repointed by C: the throwaway `test/Makefile` was deleted (CMake build, `d2553e3`). This B check no longer has a target to run — marked obsolete. `Apache::Test` availability is still a C-suite deploy prerequisite; see the C section.

## C — Build system migration + integration tests + CTest

Environment note: `apxs`, APR headers, `Apache::Test` 1.43 present, but **no
`httpd` binary and no `apachectl`/`apache2ctl`**. Install-module, `configtest`,
`ctest -R integration`, and full `ctest` are deploy-gated and must land on a
provisioned CI/VM with httpd. The automated gate keeps the `ctest -R '^unit$'`
green suite.

- [x] **proves** · criterion [auto 2] `cmake --build build --target install-module` copies `mod_authn_totp.so` to `$(apxs -q LIBEXECDIR)` (`/usr/lib64/apache2`) · local env with CMake+apxs+the built DSO · build then install
      ```bash
      rm -rf build && cmake -S . -B build && cmake --build build -j --target mod_authn_totp
      # sudo: target writes to /usr/lib64/apache2
      sudo cmake --build build --target install-module
      ls -l "$(apxs -q LIBEXECDIR)/mod_authn_totp.so"
      ```
      _criterion:_ the target copies the freshly built DSO into `$(apxs -q LIBEXECDIR)`; the file is newer than the build output and non-empty. Requires sudo/write perms on the module dir.

- [x] **proves** · criterion [auto] `apachectl configtest` passes with the installed CMake-built module · local env with httpd + module installed · build+install as above, then validate
      ```bash
      apachectl configtest   # apache2ctl configtest if apachectl absent
      ```
      _criterion:_ a `syntax OK` with `mod_authn_totp.so` (CMake-built, `PREFIX ""`) loaded — proves the DSO links against httpd/APR symbols.

- [x] **proves** · criterion [auto] `ctest -R integration` boots the test/integration/TEST Apache with the CMake-built module, green+TODO-red exit 0 · deploy env (httpd + Apache::Test + module installed) · after a successful config check
      ```bash
      ctest --test-dir build -R '^integration$' --output-on-failure
      ```
      _criterion:_ `test/integration/TEST` boots an isolated Apache on the high port; green modules (401 no-creds/invalid/tamper + 2xx valid-TOTP/scratch/cookie + user_noreuse-green) pass and red-TODO (R01 F4, R02 F2, R03 F7, R04 F5) are consumed by Test::More TODO so the run exits 0; `test/integration/state/` empty (`FIXTURES` cleanup).

- [x] **proves** · criterion [auto] full `ctest` (unit + integration) exits 0 · deploy (both suites green) · run all
      ```
      ctest --test-dir build --output-on-failure
      ```
      _criterion:_ the aggregated run reproduces unit green+red-subset (run_units exit 0) AND integration green+TODO-red (test/integration/TEST exit 0) — the complete registered suite.

- [x] **proves** · criterion [auto] `t/00-cross-check.t` proves Perl `TOTP.pm` agrees with the C G5 KAT vectors · local (Perl Digest::HMAC_SHA1) · run the independent harness
      ```
      prove -I test/integration/lib test/integration/00-cross-check.t      # or: perl t/00-cross-check.t
      ```
      _criterion:_ for the RFC 6238 KAT counter steps T, `TOTP::code(secret, T)` equals the C `generate_totp_code` G5 expected output — the Perl generator is the integration harness' amber source of codes.

- [x] **proves** · manual (env) · prefork MPM for concurrency determinism · **Proven live:** the IT suite boots "Apache/2.4.67 (prefork MPM)" — concurrent determinism holds.

- [ ] **proves** · manual (env) · CI: provision a build+test runner with `apache2-dev` (apxs), `cmake`, `Apache::Test`, a live `httpd`, and the module installed to its module dir, then add a stage running `ctest --test-dir build --output-on-failure`. Current env lacks `httpd` → full suite deferred. Integration tests run via `test/integration/scripts/it-run.py` (privileged-env socket executor) — env-separated, not skipped. Matches plan "Deferred to later stage".

## D2 — Session token server-side expiry (F2)

- [x] **proves** · AC-6 now-eviction (entry older than expires evicted, within kept) · test/unit/test_units.c `G8_cb_verify_code` · both eviction branches asserted on one cb_verify_code call
      ```bash
      cd build && ctest -R '^unit$'
      ```
      _criterion:_ `G8_cb_verify_code` + `F2_token_expired` both SUCCESS, run_units exits 0. Proven (D2 Evidence line 51).
- [x] **proves** · AC-7 cookie replay after sleep expires+1 -> 401 · t/r02sessionexpiry.t (live, module-only DSO path) · module wiring (passing now, DECLINED on expiry) is excluded from the unit binary, so only a live run proves it · uses per-Directory short-expiry override (`TOTPExpires 3` in `/protected/shortexpiry`), `sleep 4` instead of 361
      ```bash
      # via IT helper (privileged env):
      ./test/integration/scripts/it-run-driver.py
      # or direct (if privileged):
      sudo cmake --build build --target install-module
      cd test/integration && ./TEST ./test/integration/r02sessionexpiry.t
      ```
       _criterion:_ green 401 proves the module DECLINEDs the wall-clock-expired cookie. Proven (IT suite green, 8 wallclock secs).
## D1 — State-machine concurrency locking (F1)

- [x] **proves** · AC auto-4 (lock fd separate from the mmap-closed target fd) · local unit run · run the unit suite; the F1 spy asserts the `.lock` fd is distinct from the mmap-closed target fd
      ```bash
      cd build && cmake --build . --target units test_units run_units && ./run_units
      ```
      _criterion:_ F1 suite SUCCESS (not in `expected_fail[]`), run_units exit 0, spy counter `spy_acquires >= 1`.

- [x] **proves** · AC auto-IT #5/#6/#7/#8 (concurrency 1/49 split, no-5xx, ratelimit, sequential) · privileged env (real httpd) · run the new concurrency `.t` files via the IT helper
      ```bash
      ./test/integration/scripts/it-run.py './test/integration/TEST ./test/integration/t09concurrency.t'
      ./test/integration/scripts/it-run.py './test/integration/TEST ./test/integration/t10userreuse-safe.t'
      ./test/integration/scripts/it-run.py './test/integration/TEST ./test/integration/t11ratelimit-race.t'
      ```
      _criterion:_ each `ab` 50x20 run reports `Non-2xx responses: 49` (of 50); alog/lst summaries show no `5xx`; sequential-50 followup all 200.

## D5 — Secret & log hygiene (F5)

- [x] **proves** · AC4/AC5/AC6/AC7 · human reads source · full log audit: confirm no credential value (secret, code, token, password) leaks beyond the named redaction blocks
      ```bash
      rg -n "ap_log_rerror|ap_log_error" mod_authn_totp.c
      rg -n "log\(log_ctx" totp_core.c
      ```
      _criterion:_ every `%s`/`%u` argument that could carry a credential is a username, a timestamp, or a `<redacted>` literal / `totp_redact_*` result.

- [x] **proves** · AC4 · human greps · no memcmp on secrets
      ```bash
      rg -n "memcmp" mod_authn_totp.c totp_core.c
      ```
      _criterion:_ the only `memcmp` compares token hashes (`memcmp(hash, sent_hash, APR_SHA1_DIGESTSIZE)`), not secret data.

- [x] **proves** · AC4/AC5/AC6/AC7 (live-log crypto) · privileged env (real httpd) · run `t/r04debugsecret.t` via the IT helper — proves debug logs omit secret/code/token/password at LogLevel debug
      ```bash
      ./test/integration/scripts/it-run.py './test/integration/TEST ./test/integration/r04debugsecret.t'
      ```
      _criterion:_ the suite (10 tests) passes — "access granted"/"access denied" logged, no `secret key is`, no raw code, no password, no base64 session-token pattern in `error_log`.

## D6 — Session cookie content hardening (F6)

- [x] **proves** · AC [auto·IT] · privileged env · green `ctest -R '^integration$'` → t09sessionreplay (valid cookie replay 2xx; cookie carries only opaque `totp=` sid, no raw code). The refuse-to-start-with-bad-provider half is the deploy probe already covered by the ticked negative-probe entry (L156).
      ```bash
      ./test/integration/scripts/it-run-driver.py
      ```
      _criterion:_ t09 passes (session cookie set, `$ck !~ /\Q$code\E/`, replay 2xx) in the green suite.

## D7 — Low-severity cleanup (F8+F10)

- [x] **proves** · F8 constant-time · code review · read `ct_memcmp` in `totp_core.c`; body is the XOR-accumulate loop (`diff |= pa[i]^pb[i]`) over all `len` bytes with no early return on first mismatch (constant O(len) on every input). Not timing-tested (per D7 Decision).
- [x] **proves** · no secret memcmp remains · grep · `rg -1n memcmp mod_authn_totp.c totp_core.c` → zero `memcmp` on module secret data (the one compare is now `ct_memcmp` at line ~830). Defers to D5 M2 criterion.
- [x] **proves** · ACC-1/2/3 unit (F8) · unit gate · run the unit suite; `F8_*` SUCCESS, run_units exit 0
      ```bash
      rm -rf build && cmake -S . -B build && cmake --build build -j --target test_units run_units && ctest --test-dir build -R '^unit$' --output-on-failure
      ```
- [x] **proves** · ACC-6/ACC-7 IT (live env) · privileged env via IT helper · green `ctest -R '^integration$'` (t05validcookie 2xx kept + t15emptyuser 401 + no r-user)
      ```bash
      ./test/integration/scripts/it-run-driver.py
      ```
      _criterion:_ t05 valid cookie replay 2xx; t15 valid TOTP 200, then tampered sid 401 with `r->user` NULL (DECLINED). Both pass in the green suite.
- [x] **proves** · generate_totp.pl relocation · path check · `ls test/integration/scripts/generate_totp.pl` exists and is tracked; repo root no longer carries it; manual A smoke step uses `./test/integration/scripts/...`

## D3 — Config defaults hardening (F3+F7)

- [x] **proves** · AC1-AC10 (unit) · unit gate · run the unit suite; `F3_*`/`F7_*` SUCCESS (dropped from `expected_fail[]`), run_units exit 0
      ```bash
      rm -rf build && cmake -S . -B build && cmake --build build -j --target mod_authn_totp test_units run_units && ctest --test-dir build -R '^unit$' --output-on-failure
      ```
      _criterion:_ the 8 new cases + updated F3/F7 suites pass; `expected_fail[]` no longer lists `F3_`/`F7_` (else gate exits 2 "stale expected list").
- [x] **proves** · AC replay-within-window → 401 · privileged env (IT helper) · green `ctest -R '^integration$'` (t10userreuse-safe 1x200/49x401 + r03noreusereplay)
      ```bash
      ./test/integration/scripts/it-run-driver.py
      ```
      _criterion:_ userreuse 50x20 same code: server default On rejects replay (49x401), no 5xx; r03 `usernoreuse` 200 then replay 401.
- [x] **proves** · AC brute-force 1000 → 401 after 5/300 · privileged env · green `t12ratelimitdefault.t` test 1 (1000 distinct invalid codes vs `t12fresh`)
      ```bash
      ./test/integration/scripts/it-run-driver.py
      ```
      _criterion:_ `denied >= 999`; distinct codes mean only the 5/300 floor produces 401s (not DisallowReuse replay).
- [x] **proves** · AC `TOTPAuthDisallowReuse off` replay → 200 · privileged env · green `ctest -R '^integration$'` → `t13reuseoff.t` (reuseoff fixture, /protected/reuseoff/ Directory)
      ```bash
      ./test/integration/scripts/it-run-driver.py
      ```
      _criterion:_ first valid code 2xx, same code replayed within window 2xx under `off` (server default On would 401).
- [x] **proves** · AC `TOTPAuthRateLimitDefault 0 0` → no throttle · privileged env · green `t12ratelimitdefault.t` test 2 vs `t12off` on `/protected/ratelimitoff/`
      ```bash
      ./test/integration/scripts/it-run-driver.py
      ```
      _criterion:_ after 100 distinct invalid attempts the correct live code is still granted 200 (unthrottled).
- [x] **proves** · AC redundant-log on `usernoreuse` (DISALLOW_REUSE in file, server default on) · privileged env (IT helper) · green suite error_log: `usernoreuse` granted 200 AND "DISALLOW_REUSE ignored: TOTPAuthDisallowReuse on" logged
      ```bash
      ./test/integration/scripts/it-run-driver.py
      ```
      _criterion:_ `usernoreuse` authenticates (200) and the warning string appears in the Apache error log; the D1 inline block is gone (no double-fire).

## D4 — Scratch code permanent consumption (F4)

- [x] **proves** · AC no-evict/append unit suite green, `expected_fail[]` shrinks · unit gate · `./run_units` (via cmake `build/run_units`); `F4_scratch_consumed` passes, `F4_` dropped from expected_fail
      ```bash
      cd build && cmake --build . --target run_units test_units && ./run_units
      ```
      _criterion:_ `F4_scratch_consumed` SUCCESS (exit 0), `expected_fail[]` empty (`{NULL}`) in test/unit/run_units.c:21 — proven.
- [x] **proves** · AC scratch used once → 2xx, reused → 401 (permanent) · privileged env via IT helper · green `ctest -R '^integration$'` (r01scratchreuse + t04validscratch)
      ```bash
      ./test/integration/scripts/it-run-driver.py   # runs full t/*.t in privileged env
      ```
      _criterion:_ r01 `testuser` first-use 200, same code 401 (permanently consumed, not evicted); t04 scratch 2xx.

## E1 — Config-parser NULL-guard (F1 run-2)

- [x] **proves** · criterion [human] Live malformed-config request returns 401 not 5xx · **Automated** as subtest 3 of `t/t21configtest-formsize.t` (runs in the live privileged suite; Basic-auth GET against four malformed user-config fixtures → 401/400, never 5xx/crash). Manual path below documents intent.
      ```bash
      ./test/integration/scripts/it-run.py './test/integration/TEST ./test/integration/t21configtest-formsize.t'
      ```
      _criterion:_ a bounded HTTP `401` (AUTH_DENIED) — NOT a `5xx`, connection-reset, or child crash — for a user whose config is missing a `WINDOW_SIZE` value, `RATE_LIMIT` count, `RATE_LIMIT` seconds, or base32 secret. **Proven live:** `t/t21configtest-formsize.t .. ok`, subtest 3 `E1: malformed config -> 401` all 4 cases pass in the PASS run.

## E3 — Relocate docker/ → test/docker/ (F3 run-2)

- [ ] **proves** · criterion [human] relocated sample builds + runs end-to-end with same secret (`totp-auth-apache:2.4.67`), check URL returns 200 · local env with Docker · build, start, request with a live code, tear down
      ```bash
      docker compose -f test/docker/docker-compose.yml build
      docker compose -f test/docker/docker-compose.yml up -d
      curl -u "testuser:$(perl test/integration/scripts/generate_totp.pl)" -w '%{http_code}\n' http://localhost:8080/protected/
      docker compose -f test/docker/docker-compose.yml down
      ```
      _criterion:_ build succeeds (image `totp-auth-apache:2.4.67`); container starts on :8080; `curl` with a live code returns `200`; `down` cleans up. Proves the rebased `test/docker/` paths + repo-root `context: ..` still work end-to-end with the same test-fixture secret. One-time relocation proof — not an ongoing deploy step.

## E2 — Scratch-consume semantic return (F2 run-2)

- [x] **proves** · criterion [auto·IT] r05scratchconcurrency 1×2xx/49×401 + follow-up 401 + different-unused 2xx · privileged env (real httpd + prefork MPM + module DSO) · run `t/r05scratchconcurrency.t` via the IT helper
      ```bash
      ./test/integration/scripts/it-run.py './test/integration/TEST ./test/integration/r05scratchconcurrency.t'
      # or, for the full suite:
      ./test/integration/scripts/it-run-driver.py
      ```
      _criterion:_ `ab -n 50 -c 20` against `/protected/reuseoffscratch/` with the captured scratch code reports `Non-2xx responses: 49` of `Complete requests: 50`; a follow-up sequential GET with the same scratch code → 401; a GET with a *different* unused scratch code for the same user → 200. Proves `consume_scratch_code` returns the semantic "newly persisted" result (1×2xx, not 50×2xx) in the running DSO — the unit binary links `totp_core.c` only, so this concurrency proof cannot be unit-tested. **Proven live:** `t/r05scratchconcurrency.t .. ok` in the PASS run under `Apache/2.4.67 (prefork MPM)`.

## IT helper — privileged-env integration test executor

`test/integration/scripts/it-run.py` is a stdlib-only Python socket server that runs in the
privileged env (root or capable user) and accepts shell commands over a Unix
domain socket (group read/write). An unprivileged peer in the same group
drives integration-test commands (test/integration/TEST, ctest -R integration, ab, etc.) and
captures their output remotely. Self-test: `./test/integration/scripts/it-run-selftest.sh`.

Usage (privileged env):
```bash
./test/integration/scripts/it-run.py [--socket PATH] [--gid N] [--mode MODE] 'SHELL COMMAND'
```
Protocol: `RUN` (no arg) runs the single preloaded command; `QUIT` closes.
Greeting echoes the command string. Output per command: `STATUS <exit_code>\n<output>\n__END__\n`.

Integration ACs across D1/D3/D4/D5/D6/D7 that need live httpd run via this
helper — env-separated the privileged env, not skipped-pending on the local
host.

## totp-second-factor

- [x] **proves** · criterion [human] Live form-login MFA flow (POST httpd_username+httpd_password+otp -> 2xx when both valid; 401 when either wrong) · privileged env (real httpd + rebuilt DSO + mod_auth_form + mod_session + mod_authn_file + mod_session_crypto) · install rebuilt DSO, provision the mfa htpasswd fixture, run via IT helper
      ```bash
      ./test/integration/scripts/it-run.py 'sudo cmake --build build --target install-module'
      ./test/integration/scripts/it-run.py 'sudo apachectl configtest'
      ./test/integration/scripts/it-run.py './test/integration/TEST ./test/integration/t16mfaformlogin.t'
      ```
      _criteria:_ POST (valid httpd_password + valid otp) -> 2xx; wrong second-factor password -> 401; wrong otp -> 401. **Proven live:** `t/t16mfaformlogin.t .. ok` (3/3) in the PASS run.
- [x] **proves** · criterion [H2] Live session-resume with second factor (GET with the session cookie -> 2xx without re-prompt; both factors re-checked) · privileged env · after a successful MFA login (t16), GET /protected/mfa/ with the same cookie jar; run via t17
      ```bash
      ./test/integration/scripts/it-run.py './test/integration/TEST ./test/integration/t17mfaresume.t'
      ```
      _criteria:_ valid MFA login -> GET /protected/mfa/ returns 2xx (no form); OTP re-checked via socache .codes and password via mod_authn_file from the mod_session pw field. **Proven live:** `t/t17mfaresume.t .. ok` (2/2) in the PASS run.

## hardening-scratch-refactor

- [ ] **proves** · criterion [human] crash-recovery (AC10): a scratch auth whose `consume_scratch_code` crashes between the `cb_scratch_consumed` scan and the `apr_file_rename` does not permanently lock the user out · privileged env (real httpd + prefork MPM + module DSO) · kill httpd between the scan and the rename (the only remaining persistence point on the scratch path), resume Apache, submit the same scratch code
      ```bash
      ./test/integration/scripts/it-run.py './test/integration/TEST ./test/integration/r01scratchreuse.t'   # crash-kill the child mid-consume, restart, re-GET with the same code
      # intent: the killed consume wrote NO `.scratch-consumed` entry, so the
      # retried request runs a fresh consume_scratch_code, finds code absent,
      # res==0, appends, grants 2xx. Under the pre-refactor trio, a crash between
      # mark_code_invalid and consume_scratch_code left the code reusable only
      # when TOTPAuthDisallowReuse off.
      ```
      _criterion:_ the same scratch code submitted after the restart returns **2xx** (the user is not burned by a non-attacker-triggered crash). Manual because CTest cannot simulate a kill in a ~5-instruction window.

## hardening-lock-failclosed

- [ ] **proves** · AC-2: `.lock` open failure returns 401 instead of 2xx-with-log-noise + `APLOG_ERR` naming the user · privileged env (real httpd + prefork MPM + module DSO; root for chmod of a `test/integration/state/` file) · run the new red-TODO IT via the IT helper
      ```bash
      ./test/integration/scripts/it-run.py './test/integration/TEST ./test/integration/r06lockfailclosed.t'
      # or, once the DSO is rebuilt and installed:
      ./test/integration/scripts/it-run-driver.py
      ```
      _criterion:_ with `<stateDir>/lockfail.lock` at `chmod 0000`, a valid current TOTP code for the `lockfail` fixture user returns **401** (not 2xx-with-log-noise) and the error log carries a line matching `could not open lock file` naming `lockfail`. A `chmod 0644` restore makes the next valid code return **200**. Flips green (TODO passes) when H1 lands.

## run3-fixes

- [x] **proves** · AC8 (t19 F-R3-1 oversized body → 413) · privileged env (real httpd + rebuilt DSO + mod_auth_form + mod_session + mod_authn_file + mod_session_crypto) · install rebuilt DSO, run via IT helper
      ```bash
      ./test/integration/scripts/it-run.py 'sudo cmake --build build --target install-module'
      ./test/integration/scripts/it-run.py 'sudo apachectl configtest'
      ./test/integration/scripts/it-run.py './test/integration/TEST ./test/integration/t19mfabodylimit.t'
      ```
      _criteria:_ against `/protected/mfa/bodylimit/` (TOTPAuthFormSize 256): valid POST under cap → 200; oversized (~363 B) → 413; body one byte under (255) → NOT 413; body at cap (256) → NOT 413 (strict `>`). **Proven live:** full integration suite `Result: PASS` (26 files/65 tests), `t/t19mfabodylimit.t ........ ok` 4/4.
- [x] **proves** · AC9 (t20 F-R3-2 aligned-payload resume) · privileged env · run t20
      ```bash
      ./test/integration/scripts/it-run.py './test/integration/TEST t/t20mfabodyalign.t'
      ```
      _criteria:_ Basic login as `alignusr` (8-char username, 56 B payload, 56%8==0) with valid TOTP → 200; GET resume with session cookie (no Basic) → 200 — no crash at the APR alignment boundary. **Proven:** `t/t20mfabodyalign.t ........ ok` 2/2 in the same PASS run; `access granted for user "alignusr"` + resume `access granted` in error_log.
- [x] **proves** · AC5 (configtest crypto enforcement — behavior) · privileged env · the live PASS run proved the check fires correctly: configtest with `mod_session_crypto` loaded and `TOTPAuthSecondFactorAuth file` set passes (suite booted). The negative branch (module unloaded → configtest fails naming `mod_session_crypto`) is AC11 below.
      ```bash
      ./test/integration/scripts/it-run.py 'apachectl configtest'
      ```
- [x] **proves** · AC10 (negative configtest: TOTPAuthFormSize 0) · privileged env · automated as `t/t21configtest-formsize.t` (runs inside the integration suite as root; asserts `/usr/sbin/httpd -t` rejects a zero size). The manual path below documents intent; tick when the t21 TODO passes live.
      ```bash
      ./test/integration/scripts/it-run.py 'sudo cmake --build build --target install-module'
      ./test/integration/scripts/it-run.py './test/integration/TEST ./test/integration/t21configtest-formsize.t'
      ```
      _criterion:_ `configtest` with `TOTPAuthFormSize 0` under a Location fails naming "expected a positive integer (bytes)". **Proven live:** `t/t21configtest-formsize.t .. ok` in the PASS run.
- [x] **proves** · AC11 (negative configtest: crypto unloaded + second factor) · privileged env · automated as subtest 2 of `t/t21configtest-formsize.t` (asserts `/usr/sbin/httpd -t` errors naming `mod_session_crypto` when `TOTPAuthSecondFactorAuth file` is set and the crypto module is absent; authn_file loaded so the provider resolves). Manual path below documents intent; tick when the t21 TODO passes live.
      ```bash
      ./test/integration/scripts/it-run.py './test/integration/TEST ./test/integration/t21configtest-formsize.t'
      ```
      _criterion:_ configtest with authn_file loaded + `TOTPAuthSecondFactorAuth file` but no `mod_session_crypto` fails naming `mod_session_crypto`. **Proven live:** `t21 .. ok`, `TODO passed: 1-2` (both subtests) in the PASS run.

## tmp-collision-fix

- [x] **proves** · AC-1 (U1 random tmp names + read+rename, no EEXIST) · unit gate · the new `F_tmp_collision_random_names` case pre-creates the deterministic-name tmp file the pre-fix helper WOULD have used and asserts the new helper's 100-iteration loop never surfaces an `EEXIST` warn (proves random 8-byte suffix → EXCL CREATE on a different random-named tmp succeeds, leftover deterministic file is unused, lock path reached every iteration)
      ```bash
      cd build && cmake --build . --target test_units run_units && ./run_units
      ```
      _criterion:_ `F_tmp_collision_random_names: SUCCESS`, `g_warn_count == 0` across 100 iterations, `spy_acquires >= 1`. **Proven:** `F_tmp_collision_random_names: SUCCESS` in the round-3 run, `expected_fail[]` unchanged.

- [x] **proves** · AC-3 (U2 lock-acquire fail-closed) · unit gate · the new `F_lock_acquire_fail_closed` case uses a stub `failing_lock` returning `APR_EGENERAL` and asserts the helper bails with the lock-fn status, the target file is untouched (content still `"PRECOPY"`), and `apr_file_close(tmp_file)` cleaned up the EXCL-created tmp
      ```bash
      cd build && cmake --build . --target test_units run_units && ./run_units
      ```
      _criterion:_ `F_lock_acquire_fail_closed: SUCCESS`, `st == APR_EGENERAL`, target content unchanged. **Proven:** `F_lock_acquire_fail_closed: SUCCESS` in the round-3 run.

- [x] **proves** · AC-2 (t22 live burst: 50×200 under random tmp names + lock) · privileged env (real httpd + prefork MPM + module DSO) · run the new t22 IT via the IT helper. Round-3 fix: regex inverted — `ab 2.3` OMITS the `Non-2xx responses:` line entirely when every response is 2xx (verified against the captured output), so the assertion is `Complete requests: 50` AND absence of `Non-2xx responses: [1-9]` (the explicit `0` value never appears in the ab output). Pre-fix this was RED (49×401 from the spurious `EEXIST`); post-fix ab reports `Complete requests: 50` + `Failed requests: 0` and no `Non-2xx responses:` line.
      ```bash
      ./test/integration/scripts/it-run.py './test/integration/TEST ./test/integration/t22reuseoffconcur.t'
      ```
      _criterion:_ `t/t22reuseoffconcur.t .. ok` 2/2 subtests — burst assertion + 50-follow-up no-deadlock assertion both green. Existing concurrency suite stays green (t09/t10/t11/r05) — `disallow_reuse on` semantic split is unchanged; the fix only removes the spurious EEXIST pre-gate. **Proven live:** `t/../test/integration/t22reuseoffconcur.t .. ok` 2/2 subtests in the round-3 run.

- [x] **proves** · AC-5 (distinct error-log strings for infra breakage — tmp-create vs lock-acquire) · privileged env (real httpd + prefork MPM + module DSO + same uid as stateDir owner for chmod) · run the new r07 IT via the IT helper. **Forcing mechanism that works** (round-4 correction — the round-3 "codes-as-0000-directory" claim was wrong, see below): pre-create `<stateDir>/r07tmpcreatefail.lock` as a regular file with mode 0666 (world rw; `apr_file_open` O_RDWR on an EXISTING file consults the file's mode bits, not the parent dir's perms, so the lock-open succeeds under the r-x parent), then chmod `<stateDir>` to 0555 (r-x, no write). The lock-open at `<stateDir>/<user>.lock` succeeds; the helper's `apr_file_open(<stateDir>/<user>.codes.<randomhex>, EXCL|CREATE, 0644)` fails with EACCES (creating a new file in an r-x-only directory is forbidden); the helper logs `could not create temporary file` at `totp_core.c:519` and returns the status; the wrapper translates to AUTH_DENIED (401). **Round-3 mechanism failure:** the codes-as-0000-directory-only mechanism was wrong because the tmp-create path `<stateDir>/<user>.codes.<randomhex>` is a SIBLING of `<stateDir>/<user>.codes` (a single filename inside `<stateDir>`), NOT a child of `<stateDir>/<user>.codes/`. The parent of the tmp-create is `<stateDir>`, not `<stateDir>/<user>.codes`. A chmod 0000 on `<stateDir>/<user>.codes` (a directory) is therefore inert against the tmp-create open. The codes-as-directory pre-create is preserved in the test as a documentation marker (mirrors the proposed shape) but the operative fail point is `stateDir 0555` + pre-created 0666 lock file.
      ```bash
      ./test/integration/scripts/it-run.py './test/integration/TEST ./test/integration/r07errlogfailures.t'
      ```
      _criterion:_ HTTP 401, `t/logs/error_log` contains `could not create temporary file` for `r07tmpcreatefail`, AND does NOT contain `could not open lock file` for that request, AND `<stateDir>/r07tmpcreatefail.lock` perms unchanged at 0666 (proves lock-open path wasn't collateral damage). **Proven live:** `t/r07errlogfailures.t .. ok` 4/4 in the round-4 run; `t/logs/error_log` line `[authn_totp:error] totp_update_file_helper: could not create temporary file ".../r07tmpcreatefail.codes.6a4d70c32dc2a2e7"` — the random hex suffix `6a4d70c32dc2a2e7` (8 bytes / 16 chars) proves the random tmp-name fix is on the failing path. MPM coverage: prefork only in this IT env (worker/event module dirs absent); the mechanism (random tmp names + per-user `.lock` `apr_file_lock`) is MPM-agnostic and the unit cases (`F_tmp_collision_random_names` + `F_lock_acquire_fail_closed`) prove the helper paths independently of any MPM. Worker/event MPM coverage is `manual: re-run with MPM=worker/event` if/when a multi-MPM IT env is provisioned.

## state-dir-sweep

- [ ] **proves** · AC7 (README prose replacement) · human reads `README.md` `## Troubleshooting` / orphan-scratch-file paragraph · confirm the cron-sweep language ("Orphans are not auto-cleaned; the operator may reap stale … with a cron or filesystem sweep") is gone and the load-time-sweep description is present
      ```bash
      grep -nE 'auto-cleaned|cron or filesystem sweep' README.md          # expect: no match
      grep -nE 'On module load the module sweeps each configured' README.md # expect: 1 match
      ```
      _criterion:_ the paragraph opens with "On module load the module sweeps each configured `TOTPAuthStateDir`" and names: (i) **cold start** reaps every `*.codes.*` / `*.logins.*` unconditionally; (ii) **graceful restart** reaps only files with mtime older than the TOTP step window (30 s), warns + keeps younger; (iii) match set is strict (`*.codes.*` / `*.logins.*` only — `*.codes`, `*.logins`, `*.lock`, `*.scratch-consumed` untouched); (iv) `.htaccess`-only stateDirs are not swept. Flips green on human prose check; unit gate (AC1/2/3) and IT gate (AC4/5/6) are automated separately.

## deb-packaging — Debian packaging (dh-apache2 + CMake)

- [ ] **proves** · real-build-ready criterion `[human]` (AC: `dpkg-buildpackage` on a plain host builds the same .deb from committed `debian/`) · Debian/Ubuntu host with `build-essential debhelper dh-apache2 cmake apache2 apache2-dev libapr1-dev` · from a fresh checkout of `feature/deb-packaging`:
      ```bash
      dpkg-buildpackage -b -us -uc
      ls -l ../libapache2-mod-authn-totp_1.1.0_*.deb
      ```
      _criterion:_ succeeds and emits `libapache2-mod-authn-totp_1.1.0_*.deb` from the committed `debian/` files — proves the files are not Docker-shaped.
- [ ] **proves** · postinst auto-enable criterion `[human]` · Debian/Ubuntu host with Apache installed · install the built `.deb`, confirm the fresh-install auto-enable lands and the upgrade guard holds:
      ```bash
      sudo apt install ./libapache2-mod-authn-totp_1.1.0_*.deb   # or: sudo dpkg -i
      ls -l /etc/apache2/mods-enabled/authn_totp.*                 # expect symlinks -> ../mods-available/
      sudo apachectl -t                                             # expect syntax OK with authn_totp loaded
      sudo dpkg -i libapache2-mod-authn-totp_1.1.0_*.deb          # reinstall (upgrade path, $2 set)
      ```
      _criterion:_ first install auto-enables (symlinks present, `apachectl -t` OK); a reinstall/upgrade does **not** re-fire `enmod` — enabled state preserved, not clobbered.
- [ ] **proves** · gate-proof criterion `[auto]` (unit suite fails the package build on failure) at the dpkg level · Debian host with the build toolchain · deliberate negative probe:
      ```bash
      sed -i 's/return 0/return 1/' test/unit/run_units.c   # force a unit gate failure
      dpkg-buildpackage -b -us -uc >/tmp/dpkg.log 2>&1; echo "exit=$?"
      git checkout test/unit/run_units.c                     # restore
      grep -E 'tests? failed|dh_auto_test|Error' /tmp/dpkg.log | tail
      ```
      _criterion:_ `dpkg-buildpackage` **fails** (non-zero) during `dh_auto_test` when a unit fails — proving the package gate is strict, unlike mod-tile's `|| echo "Ignoring test failures"`. The `-DTOTP_ENABLE_INTEGRATION_TESTS=OFF` in `debian/rules` makes the same build pass with no live httpd, so the failure is attributable to the unit failure.
- [x] **proves** · Docker harness AC-auto-3 (the `.deb` artifact + contents) · host with Docker + the repo on `feature/deb-packaging` · build the harness and confirm the `.deb` verifies:
      ```bash
      docker compose -f test/packaging/docker-compose.yml build
      docker compose -f test/packaging/docker-compose.yml run --rm deb-build
      ```
      _criterion:_ build succeeds and `verify-deb.sh` reports `verify-deb: OK` — named `.deb` emitted with the DSO at `usr/lib/apache2/modules/`, the exact `LoadModule authn_totp_module` line, fresh-install-only postinst/prerm wiring, and `README.md` under `/usr/share/doc/`. **Proven:** `verify-deb: OK` — DSO, `authn_totp.load`, README.md.gz, postinst/prerm all present in the built `.deb`.

## user-filename-mode — per-user filenames: raw or base32

- [ ] **proves** · Build-default-injection criterion: a configure with `-DTOTP_FILENAME_MODE=base32` yields `TOTP_DEFAULT_FILENAME_MODE` = `base32` AND a user in a section that omits the directive is looked up under the base32 basename · a second built+installed DSO and a live login that omits the directive (the macro half is agent-proven; the end-to-end half needs the privileged env) · build `cmake -S . -B build-b32 -DTOTP_FILENAME_MODE=base32`, install that DSO, log in an email user in a Directory without `TOTPAuthUserFilenameMode`
      ```bash
      rm -rf build-b32 && cmake -S . -B build-b32 -DTOTP_FILENAME_MODE=base32 \
        && cmake --build build-b32 -j --target mod_authn_totp
      grep TOTP_DEFAULT_FILENAME_MODE build-b32/totp_defaults.h   # expect "base32"
      # privileged: install build-b32/mod_authn_totp.so, then GET an email user
      ```
      _criterion:_ the macro grep shows `"base32"` (the agent-proven half) and, in the privileged run, the directory that omits the directive authenticates the email user from its base32-named token file -> 200.

## Retired — not tracked by ristretto
Rollout steps from an older format. ristretto no longer reads this section;
keep or delete it as you like.

- [x] **deploy** · clock-skew documentation · README.md `## Troubleshooting` · keep existing NTP line verbatim; append "A backward wall-clock step may expire a fresh cookie early; that is a safe failure — the client re-authenticates." Present at README.md:129.
- [x] **deploy** · — · privileged env (real httpd) · ensure prefork Apache MPM for concurrency determinism
      ```bash
      ./test/integration/scripts/it-run.py 'apachectl -V | grep -i "Server MPM"'
      ```
      _criterion:_ `apachectl -V` reports prefork. If not prefork, load `mpm_prefork_module` (worker/event serializes the race under APR_THREAD locks, making concurrency assertions non-reproducible). Unblocks T09/T10/T11. Kind: deploy (env setup, not a feature proof).
- [x] **deploy** · — · httpd.conf · `LoadModule socache_shmcb_module` (or matching provider for the `TOTPAuthSessionCache` value) REQUIRED; module refuses to start without it (`post_config` → 500 + error log naming provider)
- [x] **deploy** · — · httpd.conf · `TOTPAuthSessionCache shmcb` directive sets the provider (or operator relies on the default)
- [x] **deploy** · — · README ¶ · sessions lost on restart when provider backing didn't persist — acceptable-loss line documented
- [x] **deploy** · — · test/integration/conf/extra.conf · must include the directive; tests fail to boot otherwise (runs via IT helper config tests)
- [x] **deploy** · — · privileged env · install-module + IT prep: `sudo cmake --build build --target install-module`, then `configtest`
      ```bash
      ./test/integration/scripts/it-run.py 'apachectl configtest'
      ```
- [x] **deploy** · — · privileged env · negative probe: point `TOTPAuthSessionCache` at a provider NOT loaded, start apache, assert configtest/start fails with HTTP 500 + error log naming `TOTPAuthSessionCache` and the provider
- [x] **deploy** · — · human verifies README.md · `## Troubleshooting` no longer instructs compiling with `DEBUG_TOTP_AUTH` and carries the credential-exposure warning
- [x] **deploy** · breaking-change note · project docs · existing deployments without per-user DISALLOW_REUSE get server-default-on (replay blocked); deployments with per-user DISALLOW_REUSE get redundant warning; opt-out `TOTPAuthDisallowReuse off`. Same for RATE_LIMIT / `TOTPAuthRateLimitDefault 0 0`.
      - Written in README.md `## Upgrade / breaking changes`: DisallowReuse defaults on + redundant-warning + `off` opt-out; RateLimitDefault `5 300` + `0 0`; `TOTPExpires`→`TOTPAuthExpires` rename.
- [x] **deploy** · R6 `TOTPExpires`→`TOTPAuthExpires` rename · configtest fails on old name — existing configs using `TOTPExpires` must update or configtest fails; release note must call this out
      ```bash
      apache2ctl configtest
      ```
      _criterion:_ fails with unknown directive `TOTPExpires` until configs renamed.
- [x] **deploy** · permanent set, bounded · production state dir · consumed `.scratch-consumed` never cleaned, < 160 B/user (10 x totp_scratch_entry)
      ```bash
      find state -name '*.scratch-consumed' -exec wc -c {} +
      ```
      _criterion:_ observed `test/integration/state/*.scratch-consumed` = 16 B each (one 16 B `totp_scratch_entry`), max 16 B/user — under the 160 B bound; files persist across runs (never cleaned).
- [x] **deploy** · — · httpd.conf + module DSO · `LoadModule auth_form_module` + `mod_session_crypto` + `mod_authn_file` REQUIRED when a second factor (`TOTPAuthSecondFactorAuth`) is set; `configtest` errors if the named provider module is absent. Module works without any of them when the directive is unset.
      ```bash
      ./test/integration/scripts/it-run.py 'apachectl configtest'   # with authn_file unloaded, expect failure naming the provider
      ```
      _criterion:_ the required modules are present in the test config (`test/integration/conf/extra.conf.in` L14-17) and the enforcement fires — AC11/t21 proved the linked-module negative (crypto absent → configtest errors naming `mod_session_crypto`); the matching provider check (`ap_lookup_provider` fail→config error) is the code path t16 depends on.
- [x] **deploy** · — · README · document the 3 new directives + form-login setup + AuthFormFakeBasicAuth footgun + active re-verification model + required LoadModule list.
- [ ] **deploy** · — · README · document: "scratch codes are no longer written to `<stateDir>/<user>.codes`; existing pre-refactor entries age out via the normal TOTP expiry window on the next TOTP auth for that user. `.scratch-consumed` remains the single permanent consumption record."
- [ ] **deploy** · — · production stateDir · if `authn_totp` starts returning 401 for users with a transiently-unwritable `.lock` (full disk, SELinux, container overlay fs), the cause is the new fail-closed path; check `chmod`/`chown`/`df` on `stateDir`. Documented in README.md`## Troubleshooting`; the README `TOTPAuthStateDir` comment additionally warns that an unopenable `.lock` denies auth rather than proceeding lockless.
- [x] **deploy** · — · httpd.conf + module DSO · `TOTPAuthFormSize` new directive — operators with custom MFA deployments may set it to a non-default value; `configtest` validates. No migration — default 8192 unchanged, existing configs behave identically.
- [x] **deploy** · — · README · `TOTPAuthFormSize` directive table entry + body cap / `LimitRequestBody` guidance + crypto configtest enforcement text in the second-factor section.

## user-provision-script — provisioning CLI + distro build defaults

- [ ] **proves** · criterion [human] Packaging (artifact): the built `.deb` ships `usr/libexec/provision-totp-user` and `verify-deb.sh` passes on it · `dpkg-buildpackage` and Docker are not available in the agent environment (no `dpkg-buildpackage` binary; `docker info` → permission denied on `/var/run/docker.sock`) · on a Debian/Ubuntu host from a clean checkout of this branch:
      ```bash
      dpkg-buildpackage -b -us -uc
      ls -l ../libapache2-mod-authn-totp_1.1.0_*.deb
      ./test/packaging/verify-deb.sh ../libapache2-mod-authn-totp_1.1.0_*.deb
      ```
      _criterion:_ the build succeeds, and `verify-deb.sh` prints `verify-deb: OK` with the new assertions — `/tmp/data/usr/libexec/provision-totp-user` exists, is executable, and its `DISTRO_FAMILY_CFG` is pinned to `'debian'` (proving `debian/rules`' `-DTOTP_DISTRO_FAMILY=debian` reached the generated script).

- [ ] **proves** · criterion [human] Harness end-to-end: the Docker packaging harness installs the `.deb`, runs the delegated `deploy-totp-debian.sh`, and serves a valid TOTP login for the provisioned user · no usable Docker daemon in the agent environment · `docker compose -f test/packaging/docker-compose.yml build`, start the `deb-build` service, then log in with the code for the secret the provisioner reported:
      ```bash
      docker compose -f test/packaging/docker-compose.yml build
      docker compose -f test/packaging/docker-compose.yml up -d
      docker exec authn-totp cat /totp-provisioned
      # copy the reported TOTP secret (base32) and second-factor password:
      SECRET=<paste-secret>
      PW=<paste-second-factor-pw>
      CODE=$(perl -I test/integration/lib -MTOTP -e 'print TOTP::code($ARGV[0], int(time()/30))' "$SECRET")
      # The sample site is AuthType form, so POST the three fields; a Basic
      # -u header is never consumed by mod_auth_form.
      curl -s -o /dev/null -w '%{http_code}\n' -c /tmp/ck \
        -d "httpd_username=alice" -d "httpd_password=$PW" -d "otp=$CODE" \
        http://127.0.0.1:8080/protected
      docker compose -f test/packaging/docker-compose.yml down
      ```
      _criterion:_ the image build succeeds (so `dpkg -i` installed the package and the deploy script found `/usr/libexec/provision-totp-user`), `/totp-provisioned` shows the provisioner's report with a `token file` path and the secret, and the form POST returns `200` — proving the token file the installed tool wrote at the mode-encoded basename is the one the module looks up. (`TOTP.pm` is the RFC 6238 generator already cross-checked against the C core by `test/integration/00-cross-check.t`; the harness provisions a random secret, so it must be read from the report rather than taken from `generate_totp.pl`'s fixed test secret.)

## run6-resume-mint — t22 retirement rationale

`test/integration/t22reuseoffconcur.t` (concurrent same-code logins writing
`.codes` under `TOTPAuthDisallowReuse off`) is retired: its scenario is
infeasible after the run6-resume-mint mint delta. Under reuse-off the mint
path no longer touches `.codes` at all (no walk, no append, no tmp write, no
`.lock` open), and under reuse-on a second concurrent mint of the same code
is denied by `cb_check_code` before any tmp write. There is no code path
left that performs a concurrent same-code `.codes` write, so the test can
never exercise a collision again. The standing tmp-collision proof is the
pair of unit suites `F_tmp_collision_random_names` (random 8-byte tmp
suffixes, no deterministic-name EEXIST) and `F_lock_acquire_fail_closed`
(lock-acquire failure bails fail-closed) in `test/unit/test_units.c` — they
prove the helper's tmp-create and lock paths independently of any code-reuse
policy, and they stay green with the suite. The `reuseoffconcur` fixture
user, Directory section, and htdocs dir were removed with the test.

## run6-config-docs

- [x] **proves** · criterion [auto, pending-human residue] AGENTS.md convention line carries the ACCESS_CONF `.htaccess` exception (grep-able) · user, after the ristretto run is disarmed (hook forbids agent writes to AGENTS.md while armed) · add the convention line naming ACCESS_CONF + `.htaccess` and the five downgraded directives (TokenDir, StateDir, FilenameMode, DisallowReuse, RateLimitDefault). The line text is drafted in commit `7f30d25`'s message and in the readme.t §7 unblocker message.
      ```bash
      prove test/packaging/t/readme.t
      ```
      _criterion:_ currently 16/17 with test 17 (`readme.t` §7 AGENTS.md assertion) live-red by design; after the line lands, `prove test/packaging/t/readme.t` goes **17/17**. The ristretto house-rule hook forbids an armed agent writing AGENTS.md, so the ship cannot land it — the user does. (Landed in commit `72ed8de` at the user's request with the run disarmed: ACCESS_CONF + `.htaccess` + the five directive names on one line; `prove test/packaging/t/readme.t` **PASS** — 31/31 then, 38/38 after the rename feature's §8/§9 additions, all green.)

## run5-fixes — security-audit run-5 fixes (F1–F9)

- [ ] **proves** · criterion [human] Packaging samples carry the `b32.` namespace · the Docker `test/packaging/totp/users/testuser` sample + `docker/totp/site.conf` were provisioned in the OLD bare base32/raw names · with a deployed mixed-mode or base32 sample, re-provision through the updated `provision-totp-user` (its base32 basenames are now `b32.<enc>`) and confirm `httpd -t` (which now ERRORS on mixed-mode shared dirs) passes with the redeployed layout.
- [ ] **proves** · criterion [human] Fresh-re-deploy procedure executable end-to-end once: stop httpd → wipe stateDir → `provision-totp-user` → start → valid TOTP 200. Alpha stage has no real deployments, so this is a one-time drill proving the README section is not aspirational.
- [ ] **proves** · criterion [human] run-6 re-audit · the run-5 report itself recommends a fresh audit against the merged result (single runs find roughly half of total vulnerabilities across multiple runs). Scope: the branch diff of this fix (filename-mode namespace + registries + script hardening) with attention to regressions the audit could NOT see because the fixtures break the old repro topology.

## disallow-reuse-default-rename — directive rename close-out

- [x] **proves** · criterion [auto] readme.t §7 + §9b — AGENTS.md:249 carries `TOTPAuthDisallowReuseDefault` in the five-name context-mask line, and the old name is retired from every other living surface · the ristretto house-rule hook forbids an armed agent writing AGENTS.md (run6-config-docs precedent; it refused the edit mid-pull) · land the one-line swap (`TOTPAuthDisallowReuse` → `TOTPAuthDisallowReuseDefault` at AGENTS.md:249), then `prove test/packaging/t/readme.t` → 38/38 green. Everything else is built, committed, and gated: the full IT suite is green via the privileged driver with the renamed directive. (Landed at the user's direct request post-disarm: swap applied, `prove test/packaging/t/readme.t` → **38/38 PASS**.)
