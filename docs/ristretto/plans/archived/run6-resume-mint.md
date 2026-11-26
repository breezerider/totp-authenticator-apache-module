# run6-resume-mint — Session resume/mint hardening: form-logout revocation, resumable scratch sessions, reuse-conditional `.codes` tracking

## Spec
- Source: idea (security-audit run-6 findings F-B, F-C, hardening note 1, hygiene note 5; refinement-session rulings 2026-11-25)
- Flight: audit-run6
- Goal: honor mod_auth_form logout on TOTP-only form sections, make scratch-code sessions resumable, and write/consult `.codes` only when reuse is disallowed.

## Contract
- Acceptance:
  - [auto] IT (new TOTP-only form section + `AuthFormLogoutURI` + dedicated fixture user): login → 200 + cookie; first cookie request → 200; logout handler → logout page; replay the post-logout re-issued (user-less) cookie → 401 (proves the a′ half of the F-B fix; the stolen pre-logout blob residual is recorded in Decisions)
  - [auto] IT (scratch user, session-cookie section): scratch login → 200 + cookie; first cookie-bearing request → 200 (proves F-C, closes the audit's named coverage gap — no IT exercises scratch session resume today)
  - [auto] IT (new shared-AuthName section pair, Basic + form): cookie minted in the Basic section replayed on the form section → 401 (pins the ruled fail-close; distinct AuthNames elsewhere stay as-is)
  - [auto] IT (reuse-off section, fresh dedicated user): login grants and no `.codes` write happens — `<stateDir>/<user>.codes` absent after the request (the mint gate sits in Apache-coupled `authn_totp_check_password`, not unit-reachable)
  - [auto] Unit regression: reuse-on login still walks + appends (existing mark/reuse suites stay green)
  - [auto] IT regression net: existing resume/mint suites stay green — t03, t05, t06, t09concurrency, t09sessionreplay, r02sessionexpiry, t13, t16, t17, t18mfaeexpiry, r01, r05, t11, t12
  - [auto] Gate: `verify_totp_code` and `cb_verify_code` absent from source; the orphaned G8_cb_verify_code suite + its abts_tests.h registration removed; `run_units` gate exit 0 with `expected_fail[]` still empty
  - [auto] `t22reuseoffconcur.t` absent from the integration tree; retirement rationale recorded in `docs/ristretto/manual-checks.md`; `F_tmp_collision_random_names` + `F_lock_acquire_fail_closed` unit suites stay green as the standing tmp-collision proof
  - [auto] README carries the reuse-off mode-contract note (code replayable within its validity window; no used-code tracking in this mode) — grep-able
- Provides: resume-contract deltas — (1) no `.codes` consultation on resume (sid → socache → charset/digit checks → token HMAC under current-section secret → wall-clock expiry → MFA provider re-check remain the walk, unchanged), (2) form sections additionally require `<AuthName>-user`, (3) scratch sessions resume like TOTP sessions; mint delta — `.codes` walk+append iff effective per-user `disallow_reuse`; removed functions `verify_totp_code` (mod_authn_totp.c) and `cb_verify_code` (totp_core.c).
- Consumes: —
- Decisions:
  - Resume path no longer consults `.codes` — socache is the authoritative session store (module-private, CSPRNG-keyed, sole writer); provenance witnesses stay only where data crosses a client boundary (MFA provider re-check on the client-carried `<AuthName>-pw` stays)
  - Note-1 (`res == 1` vs `res >= 1`) is mooted by the removal — no comparison remains; the µs-collision discussion dies with it
  - Mint: `mark_code_invalid` walk + append runs iff effective per-user `disallow_reuse` (post-`apply_defaults`, never bypassed); reuse-off = no state dependency at login by design; `.logins` rate ledger unaffected (still written whenever a rate limit is configured, all modes)
  - `<AuthName>-user` required on resume only when `ap_auth_type(r)` is `form` (ruling a′); Basic resume unchanged; MFA resume unchanged (pw-clear behavior already denies post-logout)
  - Cross-mode shared-AuthName resume (Basic-minted cookie on form section) fail-closes — accepted behavior change; the inverse residual (form logout cannot revoke a Basic-section session in a shared-AuthName deployment) is the root F-B gap, accepted; module logout handler (option b) declined
  - Form-logout residual, stolen pre-logout blob: logout clears only `<AuthName>-user`/`-pw` in the session; the module has no socache remove site (sole store at mint, sole destroy at process exit), so a cookie stolen pre-logout still carries `<AuthName>-user`, passes the a′ check, and resumes post-logout until wall-clock expiry (window `min(TOTPAuthExpires, socache TTL)`, default 3600 s) — accepted residual; a′ revokes only the user-less post-logout re-issued blob, which is the cookie t33 replays (named in criterion + test); option b (module socache remove at logout) stays declined
  - `t22reuseoffconcur.t` retired: its scenario (concurrent same-code logins writing `.codes` under reuse-off) is infeasible post-change — reuse-off never writes, reuse-on denies the second mint before any tmp write; standing proof = the two tmp-collision unit suites
  - Hygiene #5: initialize the uninitialized `status` at the two surviving `ap_log_rerror` sites (mark_code_invalid, check_rate_limit wrappers); the third site dies with `verify_totp_code` deletion — no dedicated test ordered (log cosmetics only: the status field decorates the log line, no behavior rides on it; the stateDir-undefined strings are untested today and stay untested)
  - Scratch single-use semantics untouched: `consume_scratch_code` stays consume-first, fail-closed, permanent ledger
- Units:
  - a′ resume requirement + form-logout IT fixture (extra.conf.in section, conf/ token file, new .t)
  - Resume-walk removal + deletions (`verify_totp_code`, `cb_verify_code`, the orphaned G8_cb_verify_code suite; `expected_fail[]` stays empty)
  - Conditional mint mark + reuse-off no-write IT + t22 retirement
  - Scratch-resume IT
  - Cross-mode shared-AuthName IT pair
  - #5 log-site fixes + README reuse-off note
- Manual-Checks: —
- Blockers: —

## Approach
- Strategy: one flight over `authn_totp_check_authn` (resume) and `authn_totp_check_password` (mint) in mod_authn_totp.c plus the `cb_verify_code` deletion in totp_core.c. Order inside the feature: deletions first (they define the new resume shape), then the a′ requirement, then the conditional mark, tests riding each unit red→green. New IT fixtures follow house conventions: dedicated usernames (pattern `r08logoutusr`-style), token files in `test/integration/conf/`, state wiped automatically by `TEST`; the shared-AuthName pair stays raw-mode so it legally shares the standard conf/ + state/ dirs (the F1 registry conflicts only on divergent filename modes) — do NOT mint a dedicated stateDir (`TEST` wipes only state/ and state-b32/, an extra dir would never be wiped and would poison later runs); isolation comes from the dedicated usernames.
- Likely touchpoints: mod_authn_totp.c (`:1315-1375` mint branches, `:1389-1525` resume hook, `:712/:862` log sites), totp_core.{c,h} (`cb_verify_code:269-288` deleted + its totp_core.h declaration), test/unit/{test_units.c,abts/abts_tests.h}, test/integration/conf/extra.conf.in, test/integration/conf/<new fixture token files>, test/integration/htdocs/ (new form-section dir + login/logout pages), new test/integration/*.t files, deletion of test/integration/t22reuseoffconcur.t, README.md, docs/ristretto/manual-checks.md (retirement rationale)
- Depends: —
- Parallel-with: run6-parser-strict, run6-config-docs (sequential pulls; shared touchpoints: test/unit/abts/abts_tests.h, extra.conf.in, README.md — pull handles one at a time)

status: done

## Evidence

- Criterion 1 (a′ form-logout revocation): `t33formlogout.t` live IT green via privileged it-run driver — login → 200 + cookie; first cookie request → 200; logout handler → logout page; replay of the post-logout re-issued (user-less) `$post_ck` cookie → 401.
- Criterion 2 (F-C scratch resume): `t34scratchresume.t` live IT green — scratch login → 200 + cookie; first cookie-bearing request → 200.
- Criterion 3 (shared-AuthName fail-close): `t35sharedname.t` live IT green — Basic-minted cookie replayed on the form section → 401.
- Criterion 4 (reuse-off no mint): `t36reuseoffnomark.t` live IT green with dedicated user `r08nomark` — no `<stateDir>/<user>.codes` after login.
- Criterion 5 (reuse-on unit regression): mark/reuse walk+append suites green in the unit gate.
- Criterion 6 (IT regression net): t03, t05, t06, t09concurrency, t09sessionreplay, r02sessionexpiry, t13, t16, t17, t18mfaeexpiry, r01, r05, t11, t12 all green in the full run.
- Criterion 7 (deletion gate): grep confirms `verify_totp_code` and `cb_verify_code` absent from `mod_authn_totp.c` / `totp_core.{c,h}`; the orphaned `G8_cb_verify_code` suite and its `abts_tests.h` registration removed; `run_units` gate exit 0 with `expected_fail[]` still empty.
- Criterion 8 (t22 retirement): `t22reuseoffconcur.t` deleted; rationale recorded in `docs/ristretto/manual-checks.md` (§run6-resume-mint); `F_tmp_collision_random_names` + `F_lock_acquire_fail_closed` green in the unit gate.
- Criterion 9 (README note): reuse-off mode-contract note grep-able in `README.md` ("reuse-off mode contract", resume path never consults `.codes`).
- Gate summary: unit `ctest -R '^unit$'` 1/1 passed (39 suites, `expected_fail[]` empty); IT `ctest -R '^integration$'` passed in 86.7 s via the privileged it-run driver (38 programs incl. t33–t36). Log-site `status` init (#5) rides the gates — no behavior on it, per Decisions.

review: resolved · rounds: 2 · open: 0 block, 0 note, 0 lean · trimmed: 0
tier: easy (forced)
decision taken: stolen-pre-logout-form-blob residual recorded in plan Decisions (no socache remove site; resumes until wall-clock expiry; option-b logout handler stays declined)
