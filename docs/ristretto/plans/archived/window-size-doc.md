# window-size-doc — FILEFORMAT.md derivation + WINDOW_SIZE deviation

## Spec
- Source: idea
- Flight: —
- Goal: Make `docs/FILEFORMAT.md` honestly describe the format this module reads, instead of the verbatim upstream google-authenticator-libpam spec it currently claims to be.

## Contract
- Acceptance:
  - [auto] Header (lines 1-9 of `docs/FILEFORMAT.md`) states the document is a **derived** format describing the configuration file this module reads (`TOTPAuthTokenDir/<user>`), not the original upstream file. Replaces the current "vendored verbatim from google/google-authenticator-libpam" claim. Proven by a grep/read check of the file header — `grep -c "derived" docs/FILEFORMAT.md` ≥ 1 and the "vendored verbatim" phrase no longer present.
  - [auto] The `WINDOW_SIZE n` entry (the in-place body, not an appendix) describes the **actual** module semantics: `n` is the **one-sided** offset; the module iterates `for (i = -n; i <= +n; ++i)` so `WINDOW_SIZE n` yields `2n+1` valid TOTP steps (n before, the current, n after — i.e. `n*30s` before and `n*30s` after the active step), NOT `n` total. Default (no `WINDOW_SIZE` line) is **0** — only the current 30s step's code is accepted (1 valid code), NOT 3 as the upstream text claims. The upstream wording ("default window size is 3", "increase from 3 to n") is gone from the in-place entry. Proven by reading the `WINDOW_SIZE` section of the rewritten file — it states one-sided offset, default 0, 2n+1 valid steps; the stale "3" default and "n total" language absent.
  - [auto] A dedicated section at the end of the file, titled "Deviations from the upstream format", explicitly names the `WINDOW_SIZE` divergence: upstream says default 3 / total-window = n; this module says default 0 / one-sided offset = n / total = 2n+1. Section is present once, at the end. Proven by `grep -c "Deviations from the upstream" docs/FILEFORMAT.md` == 1 and the section text naming WINDOW_SIZE and the default-3-vs-0 + total-vs-one-sided contrast.
  - [auto] No behavioral code change accompanies this feature — `totp_core.c` `read_user_config_pure` (lines 322-337) and `mod_authn_totp.c` use site (line 1117) are untouched; the unit suite (`ctest --test-dir build -R '^unit$'`) stays green with no new failures and no `expected_fail[]` change. Proves the feature is doc-only.
- Provides: —
- Consumes: —
- Decisions:
  - Doc shape → (1) header reworded to "derived, describing the format for this module" (replaces "vendored verbatim" claim); (2) the `WINDOW_SIZE` body rewritten **in place** to the actual one-sided 2n+1 / default-0 semantics (no confusion on a glance); (3) a dedicated "Deviations from the upstream format" section at the end naming the WINDOW_SIZE delta explicitly. All three together: the in-place rewrite is the glanceable truth, the trailing section is the explicit delta for anyone tracing provenance.
  - Doc-only → no code change; `totp_core.c`/`mod_authn_totp.c` untouched; the unit gate stays green with no `expected_fail[]` change. `WINDOW_SIZE` parsing/semantics are NOT being changed — only the documentation is brought into line with what the code has done all along.
  - Scratch-code section left as-is → the upstream text's "8-digit scratch code" description matches this module (confirmed by D4 / E2 scratch path); no deviation there, no rewrite needed.
- Units: —
- Manual-Checks: —
- Blockers: —

## Approach
- One-file edit: `docs/FILEFORMAT.md`. Three regions:
  - **Header (lines 1-9):** replace the "vendored verbatim from google/google-authenticator-libpam (commit fetched against master) ... This module uses a TOTP subset of the format" sentence with a "derived from" framing — the document describes the configuration file this module reads; it is based on the upstream format, with the deviations documented in the final section.
  - **`WINDOW_SIZE n` entry (lines 67-76):** rewrite in place. State that `n` is the one-sided offset (the module accepts codes for steps `−n` through `+n` relative to the current step — i.e. `n*30s` before and `n*30s` after, STEP_SIZE seconds each), total `2n+1` valid steps; default when the line is absent is 0 (current step only, 1 valid code), NOT the upstream's 3. Drop the upstream's "increase the login window size from 3 to n" wording. Keep the in-counter-mode paragraph (HOTP) — this module does not exercise HOTP, but the upstream text isn't wrong there; leave it, or trim if confusing on a glance — the in-place rewrite targets the TOTP semantics only.
  - **New section at end, "Deviations from the upstream format":** one bullet — `WINDOW_SIZE`: upstream default 3 / total-window = n; this module default 0 / one-sided offset = n / total = 2n+1. Name both halves of the contrast.
- Likely touchpoints: `docs/FILEFORMAT.md` (one file, three regions within it).
- Depends: —
- Parallel-with: tmp-collision-fix

## Likely touchpoints
- docs/FILEFORMAT.md (one file, three regions)

## Evidence
- AC-1 (header derived-not-vendored): `grep -c "derived" docs/FILEFORMAT.md` = 1; `grep -c "vendored verbatim" docs/FILEFORMAT.md` = 0. Header reframed; vendored-verbatim phrase removed.
- AC-2 (WINDOW_SIZE one-sided 2n+1/default 0): in-place rewrite (lines 68-76):
  > `WINDOW_SIZE n` — "n" is the one-sided offset of the time-based login window. The module accepts TOTP codes for steps −n through +n relative to the current step (each step is 30 seconds). WINDOW_SIZE n therefore yields 2n+1 valid steps: n*30s of codes before the current step, the current step, and n*30s of codes after. The default when this line is absent is 0: only the current step's code is accepted (1 valid code).
  Stale "default 3" and "increase the login window size from 3 to n" wording removed from the in-place entry.
- AC-3 (Deviations section): `grep -c "^## Deviations from the upstream" docs/FILEFORMAT.md` = 1; section sits at the end of the file (line 89), names WINDOW_SIZE, contrast is upstream default-3 / total=n vs. this module default-0 / one-sided offset=n / total=2n+1.
- AC-4 (no code change): `git status` pre-commit showed only NOTICE, README.md, debian/copyright, docs/FILEFORMAT.md; no `totp_core.c`/`mod_authn_totp.c` edits; unit gate green — `build/run_units` exit 0 (no regressions, no `expected_fail[]` change).
- Gate summary: unit gate green (no code touched; doc-only).
- Review verdict: `review: clean (2 rounds)`.

status: shipped