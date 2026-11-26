# run6-parser-strict — Strict fail-closed token-file parsing (run-6 F-D + hardening notes 6, 7)

## Spec
- Source: idea (security-audit run-6 finding 4 + hardening notes 6, 7; refinement-session rulings 2026-11-25)
- Flight: audit-run6
- Goal: any option line in a per-user token file that does not follow the `" KEY VALUE` shape — or any file without a usable secret — is an error in the httpd logs and a failed authentication, never a silent skip.

## Contract
- Acceptance:
  - [auto] Unit (ABTS, pure): lone-quote final line (`"`, no trailing newline) → NULL config + ERR log (the F-D uninitialized-stack-read class dies: the guard precedes tokenization)
  - [auto] Unit: `"KEYWORD` (quote, no space) → NULL + ERR (today: mis-parsed from `&line[2]`, silently ignored)
  - [auto] Unit: `" ` (quote-space, no KEY) → NULL + ERR (today: DEBUG "skipping comment")
  - [auto] Unit: well-shaped unknown keyword (e.g. `" DISALOW_REUSE true`) → NULL + ERR
  - [auto] Unit: `" WINDOW_SIZE` missing value and non-digit value → NULL + ERR; `" RATE_LIMIT abc` → NULL + ERR
  - [auto] Unit: quoted-only file (no secret line) → NULL + ERR naming the missing secret (note 7; today: non-NULL config with `shared_key == NULL` → empty-key HMAC downstream)
  - [auto] Unit gate discipline: the three existing G10 cases that pin parse-ok on now-fatal shapes (G10_window_size_missing, G10_rate_limit_missing, G10_rate_limit_partial — test/unit/test_units.c:1166-1204) are flipped in the same change to expect NULL config + ERR; `run_units` stays exit-0 with `expected_fail[]` empty
  - [auto] Unit regression: valid minimal file (secret + options) parses as today; `" WINDOW_SIZE 99` still clamps to 32 — clamping of digit-valid values is normalization, preserved; empty lines legal (no comment syntax survives — every quoted non-option line is fatal per the ACs above); scratch-line digit-check-skip semantics unchanged; invalid base32 secret line already fatal and stays
  - [auto] `prove test/packaging/t/provision.t` stays green — the generated script writes strict-shaped files, parity untouched
  - [auto] `docs/FILEFORMAT.md` + README.md document the strict semantics — grep-able
- Provides: `read_user_config_pure` fail-closed contract — malformed option shape, unknown keyword, missing/non-digit value, or missing secret ⇒ NULL config + named ERR; both call sites (mint provider walk, resume hook) already deny on NULL, unchanged.
- Consumes: —
- Decisions:
  - Fatal set ruled: shape violations (lone quote, no-space, empty-after-quote), unknown keyword (typo protection — operator believes a policy is set when it isn't), missing/non-digit values, missing secret. All: ERR log naming line + path, return NULL, auth denied
  - Clamping preserved: `WINDOW_SIZE ≤ 32` and `RATE_LIMIT` bounds apply to digit-valid values; strictness kills only non-digit/missing values, never normalization
  - Scratch-code lines are not options: current ERR + skip stays (a bad scratch line never denied the file)
  - Secret branch unchanged: invalid base32 already fails closed (`:478-484` precedent) — the EOF check extends the same discipline to the secret-missing case
  - Hand-edited files that "worked" with sloppy lines now hard-fail every auth attempt for that user until fixed — intended; the provisioning script is unaffected (it already writes strict shapes)
  - `run_units` gate: the strict semantics deliberately reverse three standing G10 expectations (missing/partial values were parse-ok with defaults, now fatal) — the G10 cases flip to NULL+ERR in the same change, so `expected_fail[]` stays empty and the gate stays exit-0; suite additions themselves are green-on-land
- Units:
  - Quoted-branch shape guard + unknown-keyword fatal + value-error fatal (single rewrite of the quoted branch in `read_user_config_pure`)
  - EOF missing-secret check (mirror of the invalid-base32 precedent)
  - ABTS suite extension + G10 case flips (missing/partial values now NULL+ERR) + `docs/FILEFORMAT.md` + README.md strict-semantics notes
- Manual-Checks: —
- Blockers: —

## Approach
- Strategy: one rewrite of the quoted-line branch in `read_user_config_pure` (totp_core.c:397-505) — guard first (line length ≥ 2 and `line[1] == ' '`), then keyword dispatch where every non-match is fatal instead of DEBUG-skip; plus one EOF check before `return user_config`. All pure APR — the unit harness reaches it without Apache. Log strings must never echo the secret line (redaction discipline); naming the unknown keyword or the offending value stays — that echo is the typo-protection value the fatal set exists for, and today's value-error strings already do it.
- Likely touchpoints: totp_core.c (`read_user_config_pure:397-505`), test/unit/{test_units.c,abts/abts_tests.h}, docs/FILEFORMAT.md, README.md (one line on strict parse behavior)
- Depends: —
- Parallel-with: run6-resume-mint, run6-config-docs (shared touchpoints: abts_tests.h registration, README.md)

## Evidence

- Criterion 1–4 (shape/unknown fatal): `G13_parser_strict` suite green — `G13_lone_quote_case`, `G13_quote_no_space_case`, `G13_quote_space_no_key_case`, `G13_unknown_keyword_case` each assert NULL config + ERR (test/unit/test_units.c:1795-1839).
- Criterion 5 (value errors): `" WINDOW_SIZE` non-digit and `" RATE_LIMIT abc` fatal in G13; the missing-value half is held by the flipped `G10_window_size_missing` (per lean test finding, G13's duplicate half deleted in commit `4c81dd4` — no assertion lost).
- Criterion 6 (missing secret): G13 quoted-only-file case → NULL + ERR naming the missing secret.
- Criterion 7 (G10 flips + gate discipline): `G10_window_size_missing` / `G10_rate_limit_missing` / `G10_rate_limit_partial` now expect NULL + ERR; `run_units` exit 0 with `expected_fail[]` empty (verified at close).
- Criterion 8 (regression): G13 valid-shape case parses as today; `" WINDOW_SIZE 99` still clamps to 32; scratch-line digit-check-skip unchanged.
- Criterion 9 (provision parity): `prove test/packaging/t/provision.t` → PASS, 182/182 (re-run at close).
- Criterion 10 (docs): README.md strict-parse note (line 7) + docs/FILEFORMAT.md strict fail-closed deviation entry (line 95) grep-able.
- Gate summary: unit `ctest -R '^unit$'` passed; `./build/run_units` exit 0; provision.t 182/182. No IT gate — pure-core change with no new Apache-facing behavior; both call sites deny on NULL unchanged (plan Contract).

review: notes-only · rounds: 1 · open: 0 block, 1 note, 0 lean · trimmed: 1
tier: easy (forced)

## Open findings

- note · test/integration/t21configtest-formsize.t:109-113 · E1 subtest comment still claims the four fixtures "parse to a config that never matches a real code" — three of four now fail to parse entirely (NULL) under strict semantics; the crash-guard assertion (401/400) is unaffected, only the rationale text is stale — comment-only in a TODO-gated subtest, no runtime or proof-strength effect.

status: done
