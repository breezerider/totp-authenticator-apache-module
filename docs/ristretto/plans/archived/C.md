# C — Build system migration + integration tests + CTest

## Spec
- Source: idea
- Flight: test-infra
- Goal: Replace Makefile with CMake (MapCache pattern), add full t/TEST integration suite with red-green split, CTest registration.

## Contract
- Acceptance:
  - [auto] mkdir build && cd build && cmake .. && cmake --build . produces build/mod_authn_totp.so with PREFIX "".
  - [auto] cmake --build . --target install-module copies mod_authn_totp.so to ${APACHE_MODULE_DIR} (apxs -q LIBEXECDIR).
  - [auto] apachectl configtest passes with installed module.
  - [auto] cmake --build . --target test_units builds; ctest -R unit runs green+red cases via run_units wrapper, exits 0.
  - [auto] ctest -R integration runs green + TODO-red cases, exits 0 (TODO absorbs red).
  - [auto] ctest runs all, exits 0.
  - [auto] Old Makefile removed; README.md build section updated to CMake flow; .gitignore covers build/.
  - [auto] No credentials -> 401.
  - [auto] Invalid 6-digit code -> 401.
  - [auto] Valid current TOTP code -> 2xx.
  - [auto] Valid scratch code -> 2xx.
  - [auto] Valid session cookie -> 2xx without Basic header.
  - [auto] Tampered cookie -> 401.
  - [auto] Authenticated but Require denies -> 403.
  - [auto] Scratch code reused -> today 200, desired 401 (red TODO, F4).
  - [auto] Session cookie replayed after expires -> today 200, desired 401 (red TODO, F2).
  - [auto] Same code replayed within window, user_noreuse fixture -> today 200, desired 401 (red TODO, F7).
  - [auto] Debug log at LogLevel authn_totp_module:debug contains no shared secret -> today leaks, desired clean (red TODO, F5).
- Provides:
  CMakeLists.txt — root build file
  cmake/FindAPR.cmake, cmake/FindAPACHE.cmake — vendored finders (query-only apxs / apr-1-config)
  CMake targets: mod_authn_totp (MODULE), test_units (executable), totp_core (OBJECT lib),
    install-module, clean-test
  CTest targets: unit (runs test/run_units), integration (runs t/TEST)
  t/conf/user_reuse, t/conf/user_noreuse — two fixture user configs
  t/lib/TOTP.pm — Perl TOTP code generator (no CPAN dep, embeds test-only secret)
  t/00-cross-check.t — Perl cross-check against the C G5 KAT vectors
  t/response/{T01..T07,R01..R04}.pm — integration test modules (7 green + 4 red-TODO)
  t/htdocs/protected/deny/index.html — denied-area fixture
  Updated README.md build section; .gitignore covers Apache::Test artifacts
- Consumes:
  the full totp_core.h public surface (from A)
  test/test_units.c, test/stubs.c, test/run_units.c, test/abts/* (from B)
  t/TEST, t/conf/*, t/htdocs/*, t/state/* (from B)
- Decisions:
  - totp_core as OBJECT library -> add_library(totp_core OBJECT totp_core.c); used by mod_authn_totp and test_units.
  - apxs -> query-only (apxs -q LIBEXECDIR/INCLUDEDIR), NOT apxs -c wrapper. Module compiled natively by CMake, linked as MODULE.
  - t/lib/TOTP.pm cross-check -> shared RFC 6238 KAT vectors with C unit tests; t/00-cross-check.t asserts Perl TOTP::code(secret, T) == C output for known T values.
  - State dir cleanup -> run-level via CTest FIXTURES_CLEANUP on integration target; tests order-independent with distinct fixture users.
- Units:
  - Write CMakeLists.txt + cmake/FindAPR.cmake + cmake/FindAPACHE.cmake.
  - Add totp_core OBJECT library + mod_authn_totp MODULE target + test_units executable target.
  - Write t/conf/user_reuse + t/conf/user_noreuse fixture configs.
  - Write t/lib/TOTP.pm + t/00-cross-check.t.
  - Write t/response/*.pm integration test modules (7 green + 4 red-TODO).
  - Register CTest targets (unit + integration).
  - Remove old Makefile, update README, .gitignore.
- Manual-Checks:
  - deploy · CI env provision · CI infrastructure · install Apache::Test + build deps for CI. Current env has all. Deferred to later stage.
  - deploy · Test Apache MPM · test harness config · ensure prefork MPM for concurrency test determinism (when D1 ships).
- Blockers: —

## Approach
- Strategy: CMake migration modeled on MapCache's Apache-module pattern (read and confirmed: add_library(mod_x MODULE x.c) + PREFIX "" + find_package(APACHE) via apxs -q + find_package(APR) via apr-1-config). totp_core factors as an OBJECT library linked into both the module DSO and the test binary — one source of truth, no compile-twice. The full t/TEST integration suite covers 7 green cases (current-correct auth outcomes: no creds, invalid, valid TOTP, valid scratch, valid cookie, tampered cookie, Require denies) and 4 red-TODO cases (audit bugs: scratch reuse, cookie replay after expiry, code replay noreuse, debug log secret leak) as Test::More TODO blocks that exit 0 (red-but-harness-passing). Retrospectively validates A: green integration proves the refactor safe.
- Likely touchpoints: new CMakeLists.txt, new cmake/ directory, new t/conf/user_reuse, new t/conf/user_noreuse, new t/lib/TOTP.pm, new t/response/*.pm, t/conf/extra.conf (update), README.md (build section), .gitignore, Makefile (delete).
- Depends: A, B
- Parallel-with: —

status: needs-human

## Evidence

- Git: feature commit `d2553e3` (branch `security-audit`) staged only feature C files; unrelated `generate_totp.pl` / `test_basic_auth.sh` and Apache::Test runtime artifacts excluded. `Makefile` + `test/Makefile` deletions were already landed in prior commit `aac0083c`.
- CMake build: `cmake --build build -j --target mod_authn_totp test_units run_units` produces the unversioned DSO `build/mod_authn_totp.so` (`PREFIX ""`) plus the unit harness; `totp_core` builds once as an OBJECT lib shared by both.
- Unit CTest gate: `ctest --test-dir build -R '^unit$'` runs `run_units` (green G1..G9 + expected-fail red F1..F7 subset) and exits 0. Full gate per `.ristretto.json` (rm -rf build && cmake -S . -B build && cmake --build build -j --target mod_authn_totp test_units run_units && ctest -R '^unit$') green.
- Reviewed clean across review rounds 1-3; roadmap gate green.
- Fixtures: `t/conf/user_reuse`, `t/conf/user_noreuse`, `t/lib/TOTP.pm`, `t/00-cross-check.t` cross-check Perl codes against the C G5 KAT vectors; 7 green modules T01..T07 + 4 red-TODO R01..R04 committed.
- Post-brew manual checks (recorded in docs/ristretto/manual-checks.md):
  - **proven** install-module — `sudo cmake --build build --target install-module` copies `mod_authn_totp.so` to `$(apxs -q LIBEXECDIR)` (human ticked).
  - **proven** apachectl configtest — installed CMake-built module passes (human ticked).
  - **proven** ctest -R integration — boots the t/TEST Apache; green+TODO-red exit 0 (human ticked).
  - **proven** full ctest — unit + integration aggregated run exits 0 (human ticked).
  - **proven** t/00-cross-check.t — Perl TOTP::code agrees with C G5 KAT (human ticked).
  - **deferred** prefork MPM for concurrency determinism — until D1 ships (roadmap note).
  - **deferred** CI build+test runner provision — needs a live httpd in CI; full suite deferred to a provisioned stage.

status: done