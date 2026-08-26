# hardening-formsize-upper-bound — Reject `TOTPAuthFormSize > 1 MB` at configtest

## Spec
- Source: idea (security-audit run-4 hardening note H4)
- Flight: audit-hardening-4
- Goal: `set_totp_auth_form_size` rejects values larger than 1 MB
  (`1048576`) at configtest, so the cap arithmetic in
  `mfa_body_cache_snapshot_filter` is bounded to a value where the
  signed `apr_off_t` add cannot overflow.

## Contract
- Acceptance:
  - [auto] `set_totp_auth_form_size` in `mod_authn_totp.c` rejects
    `value > 1048576` with an error string naming the 1 MB limit, e.g.
    `"TOTPAuthFormSize: value exceeds the 1 MB upper bound (1048576
    bytes)"`. Configtest (`httpd -t`) returns non-zero. Code-by-inspection;
    the setter is reachable from `t/t21configtest-formsize.t`.
  - [auto · IT helper] An integration assertion in
    `t/t21configtest-formsize.t` (extending the existing AC10/AC11
    subtests) that runs `httpd -t` with `TOTPAuthFormSize 1048577`
    allocated to a test Directory and asserts the configtest fails
    with an error naming the 1 MB limit. r-prefix pattern (TODO block
    that flips green once H4 lands).
  - [auto] Existing `TOTPAuthFormSize` rejections are unchanged: `0` is
    still rejected (the existing `n == 0` branch), non-digit values are
    still rejected (the existing `!is_digit_str` branch). Existing
    `t/t21configtest-formsize.t` AC10 (the `0` subtest) stays green.
  - [auto] The default `mfa_form_size = 8192` (set in
    `create_authn_totp_config`) and all values `1 <= n <= 1048576` are
    still accepted. Existing `t/t19mfabodylimit.t` (which uses
    `TOTPAuthFormSize 256`) stays green.
- Provides:
  - `set_totp_auth_form_size` (mod_authn_totp.c) gains an upper-bound
    branch `if (n > 1048576) return "TOTPAuthFormSize: value exceeds
    the 1 MB upper bound (1048576 bytes)"`, in addition to its
    existing non-zero and non-digit branches. A new H4 r-prefix subtest
    in `t/t21configtest-formsize.t` asserts `TOTPAuthFormSize 1048577`
    fails `httpd -t` with output naming the limit. No other directive
    affected; no runtime behaviour change for any config with
    `mfa_form_size <= 1048576` (the entire plausible MFA form size
    range — actual MFA login forms are <1 KB).
- Consumes:
  - `set_totp_auth_form_size`'s existing template (rich directive
    handler: `is_digit_str` + non-zero validation, configtest-visible
    error string) — H4 adds one more branch in the same template.
- Decisions:
  - **1 MB (`1048576`) as the bound.** The run-4 GRIND re-evaluation
    ruled. Actual MFA login forms are <1 KB; 1 MB is generous for any
    plausible MFA deployment; the bound is far below the
    `apr_off_t` overflow point at `INT64_MAX`, which is what the
    hardening defends against.
  - **Reject at configtest, not at request time.** The
    `mfa_body_cache_snapshot_filter`'s cap arithmetic already
    fails-closed under signed overflow (verified in a standalone
    harness during run-4: C promotion rules promote the negative
    `apr_off_t` to a huge unsigned, >cap, cap fires). H4 is defense in
    depth — the operator never gets to set a value that would even
    exercise that path. Configtest is the cheapest gate.
  - **No `mfa_form_size` runtime checks added.** The setter's
    validation is the only enforcement; the runtime code is unchanged.
    The existing `mfa_form_size = 0` was already unreachable in
    production (configtest rejects it); H4's upper-bound is the same
    shape.
  - **No operator-visible change for sane configs.** No reasonable
    operator sets `TOTPAuthFormSize` to > 1 MB; the README docs the
    default as 8192. The new reject only fires for a misconfiguration
    that wouldn't have worked sensibly anyway.
  - Sibling sweep: the `TOTPAuthFormSize` directive's existing
    semantics (default 8192, applies to the second-factor body cache
    cap, rejects `0`/non-digit at configtest) are unchanged; H4 is a
    one-branch extension. The totp-second-factor feature's other
    directives (`TOTPAuthSecondFactorAuth` configtest gate for
    `mod_session_crypto` and provider-module load) are unrelated. No
    cross-cutting dimension applies.
- Units: — (single one-branch edit in the setter + one IT assertion;
  no red→green cycle outside the existing `t21` extension).
- Manual-Checks: — (no [human] criteria; configtest is the gate).
- Blockers: —

## Approach
- Strategy: in `set_totp_auth_form_size`
  (`mod_authn_totp.c:207-217`), after the existing `n == 0` reject,
  add `if (n > 1048576) return "TOTPAuthFormSize: value exceeds the 1
  MB upper bound (1048576 bytes)";`. One-line + one-string. Extend
  `t/t21configtest-formsize.t` with a subtest that asserts the reject
  fires for `1048577` (and the existing subtests stay green).
- Likely touchpoints:
  - `mod_authn_totp.c:213-215` — the new upper-bound branch, between
    the existing `n == 0` check and the setter return.
  - `t/t21configtest-formsize.t` — one new subtest asserting that
    `TOTPAuthFormSize 1048577` fails configtest with an error naming
    the 1 MB limit.
- Depends: — (the existing `set_totp_auth_form_size` and `t21` are
  in the `done` totp-second-factor + run3-fixes features).
- Parallel-with: hardening-lock-failclosed,
  hardening-bodycache-write-rv, hardening-scratch-refactor
  (independent files / functions).

## Evidence

### AC-H4-1 [auto · code-by-inspection + live IT] — PROVEN
`set_totp_auth_form_size` (mod_authn_totp.c:215-216) rejects `n > 1048576`
with the 1 MB-named error string; reached by the H4 t21 subtest below
(live configtest returns non-zero).

### AC-H4-2 [auto · IT r-prefix red→green] — PROVEN (live, t21 PASS)
`t/t21configtest-formsize.t` gains `subtest 'H4: TOTPAuthFormSize > 1 MB
rejected'` (plan bumped 3→4): `configtest()` with `TOTPAuthFormSize 1048577`
under a `<Location>` returns rc != 0 and output matches
`1 MB upper bound \(1048576 bytes\)`. Written red (TODO block) before the
setter branch; flips "TODO passed" once the branch lands. AC10 (`0`
reject), AC11 (`mod_session_crypto`), E1 (malformed config 401) stay green
in the same suite run.

### AC-H4-3 [auto · no regression] — PROVEN
Existing rejections unchanged: `n == 0` branch still rejects `0`
(mod_authn_totp.c:213), `!is_digit_str` still rejects non-digit. t21 AC10
subtest (line 53) stays green in the same suite run.

### AC-H4-4 [auto · no regression] — PROVEN
Default `mfa_form_size = 8192` and all `1 <= n <= 1048576` still accepted:
the new branch is a strict `> 1048576` test placed after the `n == 0`
check. `t/t19mfabodylimit.t` (`TOTPAuthFormSize 256`, 4/4 oversized 413 /
under-cap 200) stays green.

### AC-H4-5 [auto · default acceptance] — PROVEN
Directive default 8192 untouched; configs not setting the directive
unaffected (no config change; existing MFA IT stays green).

### Gate summary
Build + live privileged IT gate green: `./t/scripts/it-run.py './t/TEST
./t/t21configtest-formsize.t'` reports the H4 subtest "TODO passed"
(configtest rejects `1048577` naming the 1 MB bound) with AC10/AC11/E1
still passing — 4/4 subtests, IT Result: PASS. No unit change (handler is
Apache-coupled `cmd_parms *`, unreachable from APR-only unit binary).

### Review verdict
One-branch setter extension + one IT assertion; matches the
`set_totp_auth_form_size` rich-directive template. No runtime behavior
change for any plausible config. Commit subject plain ASCII, feature files
only (mod_authn_totp.c, t/t21configtest-formsize.t,
docs/ristretto/manual-checks.md); nothing under `.ristretto/` staged.
AC-H4-2 integrated into the automated t21 IT gate — no `deploy`-only
caveat, no pending manual check.

status: done