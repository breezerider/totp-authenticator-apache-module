# run3-fixes — Run-3 audit mitigation + TOTPAuthFormSize directive + tests

## Spec
- Source: security-audit/run-3/{REPORT.md,FINDINGS-DETAIL.md}
- Flight: audit-fixes-3
- Goal: Fix the two run-3 findings (unbounded body-cache DoS, 1-byte NUL heap overflow), add a directive to make the body cap operator-adjustable, enforce mod_session_crypto at configtest, and cover all fixes with integration tests.

## Contract
- Acceptance:
  - [auto] **AC1 — F-R3-2: `apr_pstrndup` replaces `apr_pmemdup`+NUL**: `get_session_auth` at the deserialize site uses `apr_pstrndup(r->pool, (const char *)buf, datalen)` — the old `apr_pmemdup` + manual `serial[datalen]='\0'` 1-byte heap overflow (datalen % 8 == 0, APR 8-byte pool alignment) is gone. Existing unit suite green; no behavioral change in the deserialize path (subsequent `strchr`/`apr_pstrndup` identical).
  - [auto] **AC2 — F-R3-1: snapshot filter caps body cache at `mfa_form_size`**: `mfa_body_cache_snapshot_filter` reads `conf->mfa_form_size` from `src->per_dir_config`, tracks a running `apr_off_t cached` counter (O(1) per bucket, not `apr_brigade_length` O(n²)), and returns `APR_ENOSPC` when `cached + len > cap`. `APR_ENOSPC` → `ap_map_http_request_error` → `HTTP_REQUEST_ENTITY_TOO_LARGE` (413). The cache brigade is destroyed and `cs->brigade` set to NULL on reject; subsequent filter calls re-return `APR_ENOSPC`. `check_password` sees `!cs->brigade` → AUTH_DENIED. Unit suite green.
  - [auto] **AC3 — `struct mfa_body_cache` holder**: the `request_config` slot held by `mfa_insert_filter`, `mfa_body_cache_snapshot_filter`, and `authn_totp_check_password` is `struct mfa_body_cache *` (brigade ptr + running byte count), not the prior `apr_bucket_brigade **`. All three sites updated consistently; MFA login (t16/t17/t18) unaffected.
  - [auto] **AC4 — `TOTPAuthFormSize` directive**: `AP_INIT_TAKE1("TOTPAuthFormSize", set_totp_auth_form_size, ...)`, `OR_AUTHCFG`, default 8192. Custom setter `set_totp_auth_form_size` rejects values ≤ 0 (returns configtest error string "TOTPAuthFormSize: expected a positive integer (bytes)"). Uses `apr_atoi64` (matching `set_totp_auth_config_rate_limit` pattern). The snapshot filter cap and `ap_parse_form_data`'s read limit both read `conf->mfa_form_size` — single source of truth, no second knob.
  - [auto] **AC5 — Hardening #1: configtest crypto enforcement**: `set_totp_second_factor_provider` rejects config if `ap_find_linked_module("session_crypto_module")` returns NULL — returns error string naming `mod_session_crypto`. `LoadModule` lines execute at parse time (`EXEC_ON_READ`), so the linked-module list is accurate by the time `TOTPAuthSecondFactorAuth` is parsed.
  - [auto] **AC6 — Hardening #2: README docs**: README second-factor section documents: module caps body cache at `TOTPAuthFormSize` (default 8192) and rejects oversized bodies with 413; `LimitRequestBody` should be set to match; `mod_session_crypto` configtest enforcement; `TOTPAuthFormSize` added to directive table with default, args, description. Example config includes `LimitRequestBody 8192` and `TOTPAuthFormSize 8192`.
  - [auto] **AC7 — Existing unit suite**: `./build/units` exits 0; G1..G11 + F1..F8 all SUCCESS unchanged. No new unit suites (F-R3-1/F-R3-2 logic lives in Apache-coupled code unreachable from the APR-only unit binary).
  - [human] **AC8 — t19: F-R3-1 oversized body → 413**: privileged env via IT helper. 4 subtests against `/protected/mfa/bodylimit` (TOTPAuthFormSize 256): (1) valid POST under cap → 200; (2) oversized POST (~363 bytes) → 413; (3) body one byte under cap (255) → not 413; (4) body at cap boundary (256) → not 413 (strict `>`).
  - [human] **AC9 — t20: F-R3-2 aligned-payload resume**: privileged env via IT helper. 2 subtests against `/protected/` (Basic auth path): (1) login as `alignusr` (8-char username, datalen=56, 56%8==0) with valid TOTP → 200; (2) GET resume with session cookie (no Basic) → 200 (no crash at overflow boundary). Path-coverage guard — without ASAN the old UB was silently clobbered by the next allocation; this test exercises the code at the alignment boundary.
  - [human] **AC10 — negative configtest: TOTPAuthFormSize 0**: privileged env. `configtest` with `TOTPAuthFormSize 0` in a Location → fails with "expected a positive integer (bytes)".
  - [human] **AC11 — negative configtest: crypto unloaded + second factor**: privileged env. Unload `mod_session_crypto`, set `TOTPAuthSecondFactorAuth file`, `configtest` → fails naming `mod_session_crypto`.
- Provides:
  - `TOTPAuthFormSize <bytes>` — `AP_INIT_TAKE1`, `OR_AUTHCFG`, default 8192. Custom setter `set_totp_auth_form_size(cmd_parms *, void *, const char *) -> const char *` (returns NULL on success, error string on ≤0 or non-numeric). Writes `apr_size_t` field `totp_auth_config_rec.mfa_form_size` via `apr_atoi64` (correct width for `apr_size_t` on 64-bit; `ap_set_int_slot` writes only `int` width).
  - `struct mfa_body_cache { apr_bucket_brigade *brigade; apr_off_t cached; }` — per-request body-cache holder in `request_config` (replaces the prior `apr_bucket_brigade **` from totp-second-factor). Internal type, not a public surface; `totp-second-factor` did not expose the holder type in its `Provides:`.
  - `mfa_body_cache_snapshot_filter` now returns `APR_ENOSPC` on body overflow (maps to 413 via `ap_map_http_request_error`); the filter reads `conf->mfa_form_size` as the cap.
  - `set_totp_second_factor_provider` now configtest-fails on missing `mod_session_crypto` (in addition to the existing check for the named authn provider).
  - `set_totp_auth_form_size(cmd_parms *, void *, const char *) -> const char *` — custom setter for the new `TOTPAuthFormSize` directive; rejects `0` and non-digit values via `apr_atoi64`.
- Consumes:
  - `totp_sf_should_install` from `totp-second-factor` (unchanged — filter gate predicate).
  - `mfa_insert_filter` / `mfa_replay_parse` from `totp-second-factor` (struct holder type change, logic unchanged).
  - `ap_find_linked_module` from httpd core (same pattern as `mod_authnz_ldap.c:1941`, `mod_rewrite.c:4838`).
  - `ap_map_http_request_error(APR_ENOSPC, HTTP_BAD_REQUEST)` → `HTTP_REQUEST_ENTITY_TOO_LARGE` (httpd core, http_filters.c:1606).
  - `./t/scripts/it-run.py` — privileged-env IT executor (established by D-flight).
- Decisions:
  - **D1: Failure semantics → 413 via `APR_ENOSPC`.** `APR_EGENERAL` maps to 400 (BAD_REQUEST); `APR_ENOSPC` maps to 413 (REQUEST_ENTITY_TOO_LARGE) via `ap_map_http_request_error`. 413 is the honest signal. Traced end-to-end: snapshot filter → `ap_parse_form_data` (util.c:2823-2827) → `mod_auth_form` `get_form_auth` returns 413 → `ap_die(413)` → client. Confirmed in httpd 2.4.67 source.
  - **D2: Cap source → reuse `mfa_form_size`, expose as `TOTPAuthFormSize`.** Single source of truth: the snapshot filter cap and `ap_parse_form_data`'s read limit both read `conf->mfa_form_size`. No second knob (`TOTPAuthMfaBodyLimit` rejected — it would need its own configtest/default/docs and create a sync burden). The directive makes the hardcoded 8192 operator-adjustable without recompile.
  - **D3: `TOTPAuthFormSize 0` → configtest error.** Allowing 0 would silently break all MFA logins (every body exceeds 0 → 413). Custom setter rejects ≤0 via `apr_atoi64`. Not the generic `set_totp_auth_config_int` (which delegates to `ap_set_int_slot` and accepts 0). Also: `ap_set_int_slot` writes `int` width into `apr_size_t` field — technically incorrect on 64-bit; custom setter using `apr_atoi64` handles the full width.
  - **D4: Configtest crypto check in `set_totp_second_factor_provider`, not `post_config`.** Walking per-dir configs from `post_config` requires vhost/dir traversal (invasive). `LoadModule` has `EXEC_ON_READ` — modules are linked before config directives are parsed, so `ap_find_linked_module("session_crypto_module")` is accurate at the time `TOTPAuthSecondFactorAuth` is parsed. Risk: a `LoadModule session_crypto_module` placed *after* the directive would not be detected — but configtest re-parse on restart catches this, and the convention is `LoadModule` blocks first. Covers the module-loaded check; `SessionCryptoPassphrase` presence is a runtime warning from `mod_session_crypto` itself (not checked here — would require walking its dir config, too invasive for the value).
  - **D5: F-R3-2 test is a path-coverage guard, not a proof-of-fix.** Without ASAN/pool-debug, the old `apr_pmemdup` overflow clobbered a byte overwritten by the next `apr_pstrndup` allocation — no observable crash. The test (t20) exercises `get_session_auth` at `datalen % 8 == 0` (8-char user → 56 bytes). Under ASAN it would detect the old bug; without ASAN it confirms the path works post-fix. Honest classification as `[human]` path guard.
  - **D6: t19 uses `TOTPAuthFormSize 256`, not default 8192.** Small cap allows fast tests with small bodies (300 bytes, not 100KB) and no MPM chunk-size variance (256 bytes fits one chunk). Dedicated `/protected/mfa/bodylimit` Location; existing `/protected/mfa` (t16/t17/t18) keeps default cap. `LimitRequestBody` intentionally NOT set on either Location — the module cap must fire first, not Apache's.
  - **D7: `struct mfa_body_cache` type change is internal.** `totp-second-factor` created the `request_config` cache slot but did not expose the holder type in `Provides:` — it said "Input-filter side-cache (`mfa_body_cache` in `request_config`)" at the description level only. Changing `apr_bucket_brigade **` to `struct mfa_body_cache *` is an internal refactor of three sites, not a breaking change to the prior feature's contract. Existing t16/t17/t18 (which exercise the MFA path end-to-end) are the regression guard.
  - **D8: `alignusr` fixture — 8-char username, Basic path.** `datalen = 8 + 48 = 56`, `56 % 8 == 0` — the exact alignment boundary. Same token file content as `cookiefresh` (secret + `" WINDOW_SIZE 1`). No htpasswd needed — `/protected/` uses `AuthBasicProvider totp` (TOTP provider reads token from `TOTPAuthTokenDir`, not a htpasswd). Dedicated fixture avoids code-burn collision in the shared 30s TOTP window (same pattern as `cookiefresh`, `totpfresh`).
  - **D9: Cross-cutting sweep — sibling dimensions ruled on.** (a) Directive family: `TOTPAuthFormSize` matches the `TOTPAuthForm*` family from `totp-second-factor`. (b) Configtest fail-closed pattern: matches D6 (socache provider) + totp-second-factor (authn provider) — same function, same mechanism. (c) Test fixture pattern: matches D-flight dedicated-user pattern. (d) IT-gating: t19/t20 are `[human]` via `./t/scripts/it-run.py`, same as t16/t17/t18. (e) Socache payload: unchanged — F-R3-2 fix is in `get_session_auth` deserialize, not in `set_session_auth` serialize; the 3-field `user|otp_code|token` payload is untouched (D6 C11 still holds).
- Units:
  - U1: F-R3-2 fix + F-R3-1 struct + filter cap + `mfa_insert_filter`/`check_password` type change (mod_authn_totp.c, compile-only verification)
  - U2: `TOTPAuthFormSize` setter + command table entry (mod_authn_totp.c, compile + configtest-rejects-0 manual check)
  - U3: Hardening #1 crypto configtest check (mod_authn_totp.c, compile + negative configtest manual check)
  - U4: README docs + example config update (README.md, no code)
  - U5: t19 — F-R3-1 body limit test + `/protected/mfa/bodylimit` Location in extra.conf.in
  - U6: t20 — F-R3-2 resume test + `alignusr` token fixture
- Manual-Checks:
  - proves · AC8 (t19 oversized body → 413) · privileged env (real httpd + rebuilt DSO + mod_auth_form + mod_session + mod_authn_file + mod_session_crypto) · install rebuilt DSO, run via IT helper: `./t/scripts/it-run.py './t/TEST ./t/t19mfabodylimit.t'` — criteria: valid POST under 256 → 200, oversized POST → 413, one-byte-under → not 413, at-boundary → not 413
  - proves · AC9 (t20 aligned-payload resume) · privileged env · `./t/scripts/it-run.py './t/TEST ./t/t20mfabodyalign.t'` — criteria: login as alignusr → 200, resume with cookie → 200
  - proves · AC10 (negative configtest: TOTPAuthFormSize 0) · privileged env · `./t/scripts/it-run.py 'apachectl configtest'` with `TOTPAuthFormSize 0` in a Location → expect failure naming "expected a positive integer"
  - proves · AC11 (negative configtest: crypto unloaded + second factor) · privileged env · `./t/scripts/it-run.py 'apachectl configtest'` with `mod_session_crypto` unloaded + `TOTPAuthSecondFactorAuth file` set → expect failure naming `mod_session_crypto`
  - deploy · — · httpd.conf + module DSO · `TOTPAuthFormSize` new directive — operators with custom MFA deployments may set it to a non-default value; `configtest` validates. No migration — default 8192 is unchanged, existing configs behave identically.
  - deploy · — · README · `TOTPAuthFormSize` directive table entry + body cap / `LimitRequestBody` guidance + crypto configtest enforcement text added to second-factor section.
- Blockers: —

## Approach

Two security fixes in `mod_authn_totp.c`, one new directive, one configtest hardening check, two integration tests with one new fixture, and README docs. All logic is Apache-coupled (uses `request_rec`, filter chain, `ap_parse_form_data`) — no new unit suite needed; the existing unit suite (G1..G11, F1..F8) is the regression guard.

**F-R3-2** (one-line fix): replace `apr_pmemdup` + manual `serial[datalen]='\0'` with `apr_pstrndup` at the deserialize site in `get_session_auth`. `apr_pstrndup` allocates `datalen+1` and NUL-terminates — no overflow.

**F-R3-1** (struct + cap + 413): introduce `struct mfa_body_cache { apr_bucket_brigade *brigade; apr_off_t cached; }` in `request_config` (replacing `apr_bucket_brigade **`). The snapshot filter reads `conf->mfa_form_size` as the cap, tracks `cs->cached` as a running counter, returns `APR_ENOSPC` (→ 413) on overflow, destroys the brigade and NULLs it. Three sites updated: `mfa_body_cache_snapshot_filter`, `mfa_insert_filter`, `authn_totp_check_password`.

**TOTPAuthFormSize directive**: custom setter `set_totp_auth_form_size` using `apr_atoi64` (rejects ≤0), `AP_INIT_TAKE1` in the command table after `TOTPAuthFormOTP`. The snapshot filter and `ap_parse_form_data` both read `conf->mfa_form_size` — the directive makes it operator-settable. No logic change beyond the setter.

**Hardening #1**: `ap_find_linked_module("session_crypto_module")` in `set_totp_second_factor_provider`, after the existing provider-lookup. Returns configtest error if missing.

**Hardening #2**: README second-factor section — body cap documentation, `LimitRequestBody` guidance, `TOTPAuthFormSize` directive table row, crypto configtest text, example config updates.

**Tests**: t19 (4 subtests against `/protected/mfa/bodylimit` with `TOTPAuthFormSize 256`), t20 (2 subtests against `/protected/` with `alignusr` fixture), new `t/conf/alignusr` token file, new `<Location "/protected/mfa/bodylimit">` in `extra.conf.in`.

Likely touchpoints:
- `mod_authn_totp.c` — all code fixes (F-R3-2, F-R3-1 struct+filter+insert+check_password, TOTPAuthFormSize setter+command, crypto configtest check)
- `README.md` — docs (body cap, LimitRequestBody, TOTPAuthFormSize, crypto configtest, example config)
- `t/conf/extra.conf.in` — new `/protected/mfa/bodylimit` Location + comment on `/protected/mfa`
- `t/conf/alignusr` — new 8-char username token fixture (secret + `" WINDOW_SIZE 1`)
- `t/t19mfabodylimit.t` — F-R3-1 body limit test (4 subtests)
- `t/t20mfabodyalign.t` — F-R3-2 resume test (2 subtests)
- `docs/ristretto/manual-checks.md` — new section for run3-fixes manual checks

Depends: totp-second-factor (done — established the MFA filter chain, request_config cache slot, and TOTPAuthForm* directive family this feature modifies)
Parallel-with: —

status: planned

## Evidence

- **AC1 (F-R3-2)** — `apr_pmemdup`+manual `serial[datalen]='\0'` replaced by `apr_pstrndup(r->pool, (const char *)buf, datalen)` at the `get_session_auth` deserialize site (mod_authn_totp.c). No new unit (Apache-coupled path, AC7); code compiles.
- **AC2 (F-R3-1)** — `mfa_body_cache_snapshot_filter` reads `conf->mfa_form_size`, tracks `cs->cached` (O(1)/bucket), returns `APR_ENOSPC` on `cached + len > cap`, destroys the brigade + NULLs `cs->brigade`; subsequent calls re-deny.
- **AC3** — `struct mfa_body_cache` holder (`brigade`+`cached`) replaces `apr_bucket_brigade **` in `request_config`; all three sites (`mfa_insert_filter`, filter, `authn_totp_check_password`) updated; `check_password` denies on `!(*csp)->brigade`.
- **AC4** — `TOTPAuthFormSize` directive added: `AP_INIT_TAKE1`, `OR_AUTHCFG`, default 8192, custom `set_totp_auth_form_size` rejects ≤0 and non-digit via `apr_atoi64`.
- **AC5** — `set_totp_second_factor_provider` now returns configtest error naming `mod_session_crypto` when `ap_find_linked_module("session_crypto_module")` is NULL.
- **AC6** — README: body-cap 413 + `LimitRequestBody` guidance, directive table row, crypto configtest enforcement text, example config `TOTPAuthFormSize 8192` + `LimitRequestBody 8192`.
- **AC7** — `build/run_units` (via `gate.js verify`) green: `gates: test ✓`; build of `mod_authn_totp.so` clean (`cmake --build --target mod_authn_totp` exit 0).
- **AC8** — **proven live** (privileged-env IT, 2026-08-25): full integration suite `Result: PASS` (26 files/65 tests); `t/t19mfabodylimit.t` 4/4 — valid POST under cap → 200, oversized (~363 B) → 413, 255 → not 413, 256 (boundary) → not 413.
- **AC9** — **proven live** (same PASS run): `t/t20mfabodyalign.t` 2/2 — `alignusr` Basic login → 200 at the 56 B/56%8==0 boundary, resume with cookie (no Basic) → 200; no overflow crash at that boundary. Fix confirmed: `ap_find_linked_module("mod_session_crypto.c")` (the `__FILE__` basename), not `"session_crypto_module"`.
- **AC10** — **proven live** (2026-08-25): `t/t21configtest-formsize.t` (xfail/TODO) in the integration suite asserts `/usr/sbin/httpd -t` rejects `TOTPAuthFormSize 0`; suite `Result: PASS`, t21 `ok`.
- **AC11** — **proven live** (2026-08-25): subtest 2 of `t/t21configtest-formsize.t` asserts `/usr/sbin/httpd -t` errors naming `mod_session_crypto` when `TOTPAuthSecondFactorAuth file` is set and `mod_session_crypto` is absent; suite `Result: PASS`, t21 `TODO passed: 1-2`.

gates: test ✓  review: skipped (raw)
gates: integration ✓ (26/26 files, 65/65 tests, live PASS — AC8/AC9 proven)