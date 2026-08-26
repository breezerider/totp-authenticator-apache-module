# B — Test groundwork + unit suite targeting desired behavior

## Spec
- Source: idea
- Flight: test-infra
- Goal: Stand up ABTS unit test harness + Perl t/TEST skeleton, with green unit tests for correct logic and red unit tests targeting desired behavior for 8 audit-fix surfaces.

## Contract
- Acceptance:
  - [auto] test/abts/{abts.c,abts.h,abts_tests.h,LICENSE,.version} exist; .version contains "apr-1.7.5"; repo NOTICE has ABTS attribution line.
  - [auto] test_units binary compiles (test/test_units.c + test/abts/abts.c + test/stubs.c + totp_core.c, linked with -lapr-1) and runs, printing ABTS summary.
  - [auto] is_digit_str: all-digit -> true, non-digit -> false, empty -> true (current behavior).
  - [auto] is_alnum_str: alnum -> true, "../" -> false, empty -> true (current behavior).
  - [auto] to_totp_timestamp: apr_time_from_sec(0) -> 0, 29s -> 0, 30s -> 1, 60s -> 2.
  - [auto] hmac_sha1: RFC 2202 test case 1 (key=\x0b*20, data="Hi There") -> b617318655057264e28bc0b6fb378c8ef146be00.
  - [auto] generate_totp_code: RFC 6238 KAT (key ASCII "12345678901234567890": T=59->94287082, T=1111111109->07081804, T=1111111111->14050471, T=1234567890->89005924, T=2000000000->69279037, T=20000000000->65353130).
  - [auto] generate_token_hash: deterministic output (same inputs -> same 20-byte hash; no round-trip with parse_authn_token — module-side).
  - [auto] cb_check_code: within expiry + code match + disallow_reuse=true -> res++; disallow_reuse=false -> res stays 0; beyond expiry -> entry dropped; code mismatch -> entry kept.
  - [auto] cb_verify_code: exact (timestamp, code) match -> res==1; new entry (old==NULL) -> false; within expiry ts differs -> res stays 0.
  - [auto] cb_rate_limit: within rate_limit_seconds -> res++; beyond window -> entry dropped.
  - [auto] F1 red: spy lock_fn injected into check_n_update_file_helper_pure -> assert lock called before read, held across rename, released after; stub is no-op, spy records nothing -> assertion fails.
  - [auto] F2 red: token_is_expired(sent, now, exp) -> expired true, at-boundary true, before false; stub returns false -> fails.
  - [auto] F3 red: apply_defaults with file without RATE_LIMIT, server default {5,300} -> rate_limit_count == 5; stub no-op returns 0 -> fails.
  - [auto] F4 red: cb_check_scratch_consumed(consumed_code) -> true; fresh -> false; stub returns false -> fails.
  - [auto] F5 red: totp_redact_secret(pool, secret, len) -> output contains no byte of secret; stub returns secret hex unchanged -> fails.
  - [auto] F6 red: session_stored_value(pool, raw_code, mode) -> output isn't raw code; stub returns "123456" -> fails.
  - [auto] F7 red: apply_defaults with file without DISALLOW_REUSE, server default on -> disallow_reuse == true; stub returns false -> fails.
  - [auto] F8 red: ct_memcmp(a, a, 20) -> 0; ct_memcmp(a, b, 20) -> non-zero; stub delegates to memcmp.
  - [auto] test/run_units.c wrapper compares actual failures against expected-fail set, exits 0 iff actual-failures subset of expected.
  - [human] t/TEST starts isolated Apache on configured high port with mod_authn_totp.so loaded, GET /protected/ -> 401, tears down, exits 0.
  - [auto] t/state/ is empty after run (cleanup ran).
  - [human] Throwaway Makefile fails helpfully if Apache::Test missing, naming CPAN dist.
- Provides:
  test/abts/{abts.c, abts.h, abts_tests.h, testutil.h, LICENSE, .version} — vendored ABTS from APR 1.7.5
  test/test_units.c — ABTS test binary source (9 green suites G1..G9 + 8 red suites F1..F8)
  test/test_fix.h — stable fix-seam helper prototypes shared by test_units.c and stubs.c
  test/stubs.c — stubs for the fix-gated helpers (test-only, #ifndef TOTP_HAS_Fn_FIX guards)
  test/run_units.c — ABTS runner that compares actual failures against an expected-fail set (C-level TODO equivalent)
  totp_core.c / totp_core.h — additive NULL-safe lock-hook seam (totp_core_set_lock_hooks + acquire/release), no-lock behavior preserved (F1 seam)
  t/TEST, t/conf/extra.conf, t/conf/testuser, t/htdocs/protected/, t/response/TestSmoke.pm, t/state/.gitkeep — integration skeleton
  NOTICE — ABTS attribution note (repo-root)
  Throwaway test/Makefile (APR-only, no apxs) with check-apache-test dep target (replaced by CMake in C)
  .ristretto.json — gate now also builds and runs the ABTS unit suite
  .gitignore — test/units and test/run_units build artifacts ignored
- Consumes:
  totp_core.h types: totp_user_config, totp_login_rec, totp_file_helper_cb_data, totp_file_helper_cb
  totp_core.h functions: is_digit_str, is_alnum_str, to_totp_timestamp, hmac_sha1,
    generate_totp_code, generate_token_hash, cb_check_code, cb_verify_code, cb_rate_limit,
    read_user_config_pure, check_n_update_file_helper_pure, generate_authn_token_pure,
    parse_authn_token_pure
  totp_core.h type: totp_log_fn
- Decisions:
  - Stub lifecycle -> #ifdef TOTP_HAS_Fn_FIX guards in test/stubs.c; each fix feature defines the guard, removing the stub.
  - F3/F7 defaulting seam -> separate apply_defaults(cfg, conf, log, log_ctx, user) function in totp_core; stub is no-op; tests assert propagation.
  - ABTS expected-fail wrapper -> test/run_units.c compares per-suite fail set against expected list; exits 0 iff actual subset of expected; list shrinks as fixes land.
  - Fixture secret -> committed test-only base32 secret, documented "never used in production", not TVANQ4XMI2TH4ISBFJXZMD67BU.
  - Empty-string behavior -> is_digit_str("")/is_alnum_str("") return true (loop skips); tests document current behavior, not a bug.
- Units:
  - Vendor ABTS from APR 1.7.5 into test/abts/ with LICENSE + .version + NOTICE.
  - Write test/test_units.c with 9 green suites (correct logic).
  - Write test/stubs.c with 8 stub implementations + expected-fail list.
  - Write test/run_units.c ABTS wrapper with expected-fail set comparison.
  - Stand up t/TEST Perl skeleton (extra.conf, htdocs, state, TestSmoke.pm).
  - Create t/conf/testuser fixture with test-only secret.
  - Write throwaway test/Makefile.
- Manual-Checks:
  - proves · ABTS vendoring · local repo · fetch abts.c/.h/abts_tests.h from APR 1.7.5 tag (confirmed 730 lines), commit to test/abts/. Apache-2.0, NOTICE-compatible.
  - deploy · Apache::Test provision · CI env · install Apache::Test (CPAN dist Apache-Test-1.43) + Test::More + LWP::UserAgent + HTTP::Request. Current env has all.
  - proves · t/TEST smoke · local Apache on high port · run t/TEST, confirm GET /protected/ returns 401, Apache tears down cleanly.
  - proves · throwaway Makefile dep check · local env · run make in test/, confirm helpful error if Apache::Test missing.
- Blockers: —

## Approach
- Strategy: two-framework skeleton. ABTS (C) for unit tests: 9 green suites covering correct pure logic (validation, RFC KATs, callback policy branches) + 8 red suites asserting desired behavior against stubs in test/stubs.c (stubs return current-buggy values, tests fail = red). The run_units.c wrapper compares actual failures against an expected-fail set so the binary exits 0 iff actual-failures ⊆ expected — the C-level TODO equivalent. Perl t/TEST for integration skeleton: boots an isolated Apache on a high port with the module loaded, one smoke case (GET /protected/ -> 401). A throwaway Makefile builds the test binary (replaced by CMake in C).
- Likely touchpoints: new test/abts/ directory, new test/test_units.c, new test/stubs.c, new test/run_units.c, new test/Makefile (throwaway), new t/ directory tree (t/TEST, t/conf/extra.conf, t/conf/testuser, t/htdocs/, t/state/, t/response/TestSmoke.pm), NOTICE.
- Depends: A
- Parallel-with: —

## Evidence

- Git: `140ec1f` (branch `security-audit`). Feature commit `3c7eda8` staged only feature files; unrelated `generate_totp.pl` / `test_basic_auth.sh` and gitignored `test/units` / `test/run_units` binaries excluded.
- ABTS vendored: `test/abts/` present with `.version` = apr-1.7.5, LICENSE, and repo `NOTICE` carries the ABTS attribution; `test/run_units` exit 0 (G1..G9 green, F1..F7 red ⊆ expected-fail set; F8 tracked outside strict subset — no genuine runtime red signal).
- ABTS unit suite: `make -C test clean units` builds `units`; `test/run_units` runs the expected-fail wrapper and exits 0 (actual failures ⊆ expected). Verified locally.
- Full gate (`make clean && make && make -C test units && test/run_units`, per `.ristretto.json`) passes green end-to-end as reported.
- Fix-gated seams: `test/stubs.c` guards each stub behind `#ifndef TOTP_HAS_Fn_FIX`; `totp_core.c/h` lock-hook seam is additive/NULL-safe (no-lock behavior preserved).
- Route to green: until the fix features land they define `TOTP_HAS_Fn_FIX` and remove the matching stub, the red suite turns green, and `expected_fail` in `test/run_units.c` shrinks. A regression outside the set or a stale expected entry both make `run_units` exit non-zero.
- Reviewed clean across review rounds 1-3; roadmap gate green.
- Pending human → resolved after brew (checks ticked in docs/ristretto/manual-checks.md):
  - **proven** t/TEST: t/TEST boots isolated Apache on the configured high port with mod_authn_totp.so loaded, GET /protected/ returns 401, Apache tears down, exits 0; t/state/ empty afterwards (confirmed by human).
  - **obsolete** throwaway test/Makefile check-apache-test: the Makefile was deleted by feature C (`d2553e3`, CMake migration), so this B criterion and its dep check no longer have a target. `Apache::Test` remains a C-suite deploy prerequisite (see C section).

status: done