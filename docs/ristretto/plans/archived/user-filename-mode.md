# user-filename-mode — Module: `TOTPAuthUserFilenameMode raw|base32`

## Spec
- Source: idea
- Flight: email-usernames
- Goal: Let an email (or any path-hostile) username authenticate by deriving every per-user
  filename from a base32 encoding of the username, selectable per-directory, defaulting to
  today's raw behaviour.

## Contract
- Acceptance:
  - [auto] Unit — pure `totp_user_filename()` / `totp_user_filepath()` (in `totp_core.c`):
    `base32` mode returns the RFC4648 (standard alphabet `A–Z2–7`, `APR_ENCODE_NOPADDING`)
    encoding of the username's UTF-8 bytes; `raw` mode returns the username unchanged; invalid
    username returns NULL. The filepath helper yields the exact `<dir>/<basename><suffix>` for
    the token file and each state suffix (`.codes`, `.lock`, `.logins`, `.scratch-consumed`).
    Golden vectors incl. `alice@example.org -> MFWGSY3FIBSXQYLNOBWGKLTPOJTQ`. New suite green,
    `expected_fail[]` unchanged.
  - [auto] Unit — pure username validator: in `raw` mode the accepted set is exactly `[A-Za-z0-9]`
    via the existing `is_alnum_str` (a `raw` username is both the filename and the forwarded
    identity, so alnum is the guard); in `base32` mode the accepted set is the whitelist
    `[A-Za-z0-9@._+-]` with hard rejects `/`, `\`, NUL, `|`, CR, LF, other control bytes,
    whole-name `.` / `..`, leading `.`, whitespace, and any byte >= 0x80. Enforce the
    mode-dependent length cap boundary: `raw` <= 192 bytes, `base32` <= 128 bytes. New suite green.
  - [auto] Integration — with `TOTPAuthUserFilenameMode base32` on a dedicated Directory, an
    email-named fixture user authenticates a valid TOTP -> 200, `REMOTE_USER` equals the raw
    email, and a session cookie established from that login resumes -> 200.
  - [auto] Integration — a username containing `/` (and one containing `|`) still returns 401
    under `base32` mode; `raw` mode leaves the existing integration suite green byte-for-byte.
  - [auto] Configtest — `apachectl configtest` fails with a named error when
    `TOTPAuthUserFilenameMode` carries a value other than `raw` / `base32`.
  - [auto] Build default injection — a configure with `-DTOTP_FILENAME_MODE=base32` produces a
    `totp_defaults.h` whose `TOTP_DEFAULT_FILENAME_MODE` resolves to `base32`, and a user
    authenticating in a section that omits the directive is looked up under the base32 basename;
    a default configure (no `-D`) yields `raw`. An invalid value fails configure with an error
    naming `TOTP_FILENAME_MODE`.
  - [auto] Docs — `README.md` contains the `TOTPAuthUserFilenameMode` directive-table row, the
    no-inheritance caveat, and the operator-migration section naming the renames and the
    `could not open user configuration file` diagnostic; `docs/FILEFORMAT.md` states the filename
    is the username verbatim (or its base32 encoding). Verified by grep for the directive name and
    the migration heading.
  - [auto] Gate — unit gate green (`expected_fail[]` unchanged); `check-deb-packaging.sh` still
    exits 0. The APR-only guarantee is enforced structurally: `totp_core` (OBJECT) and
    `test_units` receive only `${APR_INCLUDE_DIR}` while `APACHE_INCLUDE_DIR` is added solely to
    the DSO target, so an httpd header in `totp_core.c` breaks the unit build — proven by the
    unit target compiling and passing.
- Provides:
  - directive `TOTPAuthUserFilenameMode raw|base32` (`OR_AUTHCFG`, default `totp_default_filename_mode()`, i.e. `TOTP_DEFAULT_FILENAME_MODE`, which is `raw` unless a packager sets `-DTOTP_FILENAME_MODE`)
  - enum `totp_filename_mode { TOTP_FILENAME_RAW = 0, TOTP_FILENAME_BASE32 = 1 }`
  - `const char *totp_user_filepath(apr_pool_t *pool, const char *dir, const char *suffix, const char *username, totp_filename_mode mode, totp_log_fn log, void *log_ctx)` — returns the full per-user path (`dir` + encoded-or-raw basename + `suffix`) or NULL on invalid/NULL dir/suffix; one pure path builder for every per-user file (token file, `.codes`, `.lock`, `.logins`, `.scratch-consumed`)
  - `const char *totp_user_filename(apr_pool_t *pool, const char *username, totp_filename_mode mode, totp_log_fn log, void *log_ctx)` — the basename half of the above, exposed for the encoding contract and tests; NULL for an invalid username
  - `bool is_valid_username_pure(const char *val, totp_filename_mode mode)` — the mode-dependent username gate (includes the mode-dependent length cap)
  - `totp_filename_mode totp_filename_mode_from_token(const char *token)` and `totp_filename_mode totp_default_filename_mode(void)` — map the generated default token (and any `raw`/`base32` string, case-insensitively) to the enum; an unknown token falls back to `TOTP_FILENAME_RAW`
  - suffix constants in `totp_core.h`: `TOTP_SUFFIX_TOKEN ""`, `TOTP_SUFFIX_CODES ".codes"`, `TOTP_SUFFIX_LOCK ".lock"`, `TOTP_SUFFIX_LOGINS ".logins"`, `TOTP_SUFFIX_SCRATCH_CONSUMED ".scratch-consumed"`, and the caps `TOTP_USERNAME_MAX_RAW 192` / `TOTP_USERNAME_MAX_BASE32 128`
  - generated header `totp_defaults.h` (in `${CMAKE_BINARY_DIR}`, from `cmake/totp_defaults.h.in` via `configure_file(@ONLY)`) exposing `TOTP_DEFAULT_FILENAME_MODE` as a `raw`/`base32` token — the module's compile-time default, driven by the same `TOTP_FILENAME_MODE` cache var the provisioning script consumes, so the C default and the script default cannot drift
  - changed signature `read_user_config_pure(..., const char *user, const char *config_path)` — last parameter is now the prebuilt token-file path, not the token dir
  - encoding contract (consumed by `user-provision-script`): **standard RFC4648 base32 over the
    username's UTF-8 bytes, alphabet `A–Z2–7`, `APR_ENCODE_NOPADDING`**
  - validation contract (consumed by `user-provision-script`): `raw` = `[A-Za-z0-9]`, cap 192;
    `base32` = `[A-Za-z0-9@._+-]` with hard rejects (`/`, `\`, NUL, `|`, CR, LF, control bytes,
    `.`/`..`, leading `.`, whitespace, bytes >= 0x80), cap 128
- Consumes: —
- Decisions:
  - Directive name is exactly `TOTPAuthUserFilenameMode` (user-stated) -> spelled verbatim across code, README, configtest.
  - The module's default comes from a **generated** `totp_defaults.h` (`TOTP_DEFAULT_FILENAME_MODE`), not a hardcoded literal: `cmake/totp_defaults.h.in` is rendered by `configure_file(@ONLY)` from the `TOTP_FILENAME_MODE` cache var, which the provisioning-script feature also consumes -> the C module default and the script default are driven by one variable and cannot drift. The cache var defaults to `raw`, so an unconfigured build is byte-identical to 1.1.0; a packager who sets `-DTOTP_FILENAME_MODE=base32` moves both sides together. Accepted cache values are exactly `raw` / `base32`, validated at configure time with a `message(FATAL_ERROR ...)` naming the variable.
  - `totp_defaults.h` is generated into `${CMAKE_BINARY_DIR}`, not the source tree -> no committed build artifact; it is added to the `totp_core`/`mod_authn_totp`/`test_units` include paths and to `.gitignore`-irrelevant build output. `debian/rules` needs no change (the option default is `raw`), and `check-deb-packaging.sh`'s configure runs produce the same value.
  - The default is resolved once at configure time, so unit tests assert against `TOTP_DEFAULT_FILENAME_MODE` rather than the literal `raw` -> the `raw`-default assertion stays true for a default build and a `-DTOTP_FILENAME_MODE=base32` build proves the injection works. No test may assume the literal unless it also sets the cache var.
  - Directive value match is case-insensitive (`apr_strnatcasecmp`), matching the existing `TOTPAuthDisallowReuse` `on`/`off` handler -> `RAW`/`Base32` accepted; anything else is a named configtest error.
  - base32 variant is standard RFC4648 alphabet `A–Z2–7` with `APR_ENCODE_NOPADDING` -> matches the module's existing session-id convention (`totp_core.c:33`, `apr_pencode_base32_binary(..., APR_ENCODE_NOPADDING, ...)`) and avoids the `=` padding char in filenames.
  - Input to the encoder is the username's UTF-8 bytes -> ASCII emails are byte-identical either way and non-ASCII is defined.
  - `base32` mode applies to **all** per-user paths, not just the token file -> one pure `totp_user_filepath()` feeds the token path (`read_user_config_pure`), every state path (`.codes`, `.lock`, `.logins`, `.scratch-consumed`) and every derived tmp name; mode is coherent across `tokenDir` and `stateDir`, and the case-insensitive-FS benefit is not lost on the state dir.
  - `r->user` / `REMOTE_USER` always stay the raw username, never the encoded name -> identity and filename are decoupled; the whole point of the feature.
  - Username validation is mode-dependent: `raw` mode keeps `is_alnum_str` unchanged (accepted set `[A-Za-z0-9]`), `base32` mode uses the whitelist `[A-Za-z0-9@._+-]` with hard rejects (`/`, `\`, NUL, `|`, CR, LF, control bytes, `.`/`..`, leading `.`, whitespace, bytes >= 0x80) -> the strict `raw` set is unchanged and 1.1.0 stays byte-identical, while `base32` widens only as far as real emails need.
  - Why the `base32` whitelist exists at all: the raw username still reaches `r->user` -> `REMOTE_USER`, which the motivating deploy forwards as a trusted upstream header (`RequestHeader set X-Forwarded-Email "%{REMOTE_USER}s"`), and still enters the `user|password|token` session serial (`mod_authn_totp.c:454`, parsed `:536`) and the error log -> CR/LF would be header/log injection and `|` would corrupt session deserialization. The whitelist is the guard for those sinks; base32 only secures the on-disk name.
  - `is_alnum_str` is kept as-is (not replaced) -> the security-audit runs 1-4 treated it as load-bearing and the `G2_is_alnum_str` suite stays untouched.
  - Username length cap is mode-dependent: `raw` <= 192 bytes, `base32` <= 128 bytes -> `raw` 192 + longest state suffix (`.logins.<ts>.<rand8>`, ~35 B) = 227 < `NAME_MAX` 255; `base32` 128 -> 205 encoded + 35 = 240 < 255. The cap is enforced on the raw username in both modes.
  - Over-length username is rejected at authentication (401), not at configtest -> the username comes from the request, so configtest cannot see it.
  - RFC 5321 permits emails up to 254 bytes, which cannot be represented in `base32` mode (408 encoded) -> the 128-byte `base32` cap is a documented functional limit; operators with longer addresses are out of scope for this change.
  - Case is not normalized: `alice@…` and `Alice@…` are distinct principals -> byte-identity with the app's login id; documented as an operator rule, no case-folding directive in this change.
  - The state-dir sweep glob (`<user>.codes.*` / `<user>.logins.*`, `totp_core.c:824`) is unaffected: encoded basenames contain no `.` -> no sweep change, no new match hazard.
  - Base32 is bijective, so distinct usernames cannot collide on disk, and its output has no lower/upper pair, so it is safe on case-insensitive filesystems (APFS/NTFS) where raw usernames are not -> base32 is the recommended mode for shared/mounted stateDirs.
  - Pure encode/validate logic lives in `totp_core.c` (APR-only), Apache-coupled directive wiring in `mod_authn_totp.c` -> per AGENTS.md seam, reachable by the unit harness.
  - Seam shape is the **full-path** helper `totp_user_filepath()`: the path-format strings (`.codes`, `.lock`, `.logins`, `.scratch-consumed`, tmp suffix) move into `totp_core.c` so the real per-user paths are unit-provable with no Apache -> chosen over a basename-only helper despite larger call-site churn. The sweep glob and tmp-naming conventions are re-verified against the same constants so `totp_core.c` stays the single source of truth for state-file names.
  - `read_user_config_pure` takes a **prebuilt config path**, not a mode: its last parameter changes from `const char *token_dir` to `const char *config_path`, and the module wrapper calls `totp_user_filepath(pool, conf->tokenDir, "", user, mode, ...)` before calling it -> path-building stays in exactly one function and the reader stays mode-agnostic (it only opens a file). The three unit call sites (`test_units.c:1172,1186,1201`) pass a literal `apr_psprintf(tmp, "%s/%s", temp_dir, name)` path instead of a dir, which is truer to what those cases test (config parsing, not path resolution).
  - `scripts/check-A-standalone.sh` and `test/unit/static_A_totp_smoke.c` were deleted in `12ac8db`; the APR-only guarantee they proved is **retired as a script and re-expressed structurally**: `CMakeLists.txt` gives the `totp_core` OBJECT library and `test_units` only `${APR_INCLUDE_DIR}`, and adds `APACHE_INCLUDE_DIR` to the DSO target alone -> an httpd include in `totp_core.c` fails every build of the unit target, which is strictly stronger than an opt-in script. No guard script is reintroduced by this feature.
  - The `1.2.0` version bump is NOT part of this feature: the repo treats release bumps as a separate `chore(release)`. When that chore runs (target `1.2.0`), it must move every `1.1.0` pin together — `CMakeLists.txt` `project()` VERSION, `debian/changelog`, `test/packaging/Dockerfile` `_1.1.0_` globs (x2), `test/packaging/docker-compose.yml` image tag, `test/packaging/check-deb-packaging.sh` version grep, `docs/examples/debian/README.md` install path — or `check-deb-packaging.sh` fails on the stale grep.
  - Config inheritance: `TOTPAuthUserFilenameMode` is `OR_AUTHCFG`, and the module registers **no directory merger** (`mod_authn_totp.c:1507-1509` — dir merger and server merger are both `NULL`), so every `<Directory>`/`<Location>` gets a fresh default and **the directive does not inherit into nested sections**: an operator must repeat it wherever it applies. No merger is added by this feature (that would touch every directive in the module). Documented in README alongside the directive. Directories may use different modes; mixed modes for one user across Directories remain the operator's responsibility.
  - The MFA / form-login path shares the same gate and mode as the Basic path (both go through `authn_totp_check_password`) -> an email `httpd_username` works there too; no separate ruling.
  - Locale/encoding dimension: the accepted `base32` input is ASCII-only by the whitelist and encoded as UTF-8 bytes for the filepath -> identical on every platform, no locale-dependent behaviour. `raw` mode stays ASCII alnum.
  - Ownership / tenancy dimension: does not apply — usernames are the only identity axis; files remain per-username and share `stateDir` as today.
  - The parse-time `stateDir` registry (state-dir-sweep) is unaffected -> the directive does not change stateDir resolution or the sweep match set.
  - Switching an existing deployment from `raw` to `base32` (or back) requires an **operator-run migration**: every per-user token file and every state file must be renamed to the new basename. This feature ships **no** migration helper, no configtest probe, and no startup scan -> the module cannot reliably infer an operator's on-disk naming without scanning `tokenDir` (O(users), possibly a network FS), and a `raw`-shaped name is itself valid base32 input, so a probe would be unsound.
  - The failure mode when the mode and the on-disk names disagree is **fail-closed and logged**: `read_user_config_pure` emits `read_user_config: could not open user configuration file "<path>"` and authentication returns 401. The README documents the rename requirement and this exact log line as the migration diagnostic.
  - The one-time `raw`->`base32` scratch-code consequence is documented, not remediated: an existing `<rawuser>.scratch-consumed` stays under its old name, so a previously consumed scratch code becomes usable once more after the switch -> the README tells operators to accept the one-time reset or re-provision scratch codes.
- Units:
  - U1 — pure core: add `totp_filename_mode`, `is_valid_username_pure`, `totp_user_filename`, `totp_user_filepath` to `totp_core.{c,h}` with the mode-dependent whitelist and caps; unit suites (validator + golden vectors + filepath suffixes). `expected_fail[]` unchanged.
  - U2 — generated default + directive wiring: `cmake/totp_defaults.h.in` + `configure_file(@ONLY)` from the `TOTP_FILENAME_MODE` cache var (validated `raw`/`base32`, default `raw`, `FATAL_ERROR` naming the var otherwise); `user_filename_mode` field on `totp_auth_config_rec` defaulting to `TOTP_DEFAULT_FILENAME_MODE`; `set_totp_user_filename_mode` handler (named configtest error for a bad value); `authn_totp_cmds[]` entry.
  - U3 — path routing: route all four state paths + tmp naming through `totp_user_filepath`; change `read_user_config_pure`'s last param to a prebuilt `config_path` and have the module wrapper build it via `totp_user_filepath(tokenDir, "")`; update the 3 unit call sites; keep `r->user`/session/logs on the raw username.
  - U4 — integration: email fixture + dedicated `TOTPAuthUserFilenameMode base32` Directory; assert 200 + `REMOTE_USER` = email + cookie resume; assert `/` and `|` usernames -> 401; confirm existing `raw` suite green.
  - U5 — docs: README directive table + email example + byte-identity/length/case-sensitive-FS notes + the no-inheritance caveat (`OR_AUTHCFG`, no dir merger, repeat the directive per section) + the **operator migration** section (rename every token and state file to the new basename; the `could not open user configuration file` log line as the diagnostic; the one-time scratch-code reset); `docs/FILEFORMAT.md` filename-verbatim note. No version bump (separate release chore).
- Manual-Checks: —
- Blockers: —

## Approach
- Strategy: add one enum + three pure functions to `totp_core.c` (`is_valid_username_pure`,
  `totp_user_filename`, `totp_user_filepath`) that own both the mode-dependent validation and the
  path-format strings; teach `mod_authn_totp.c` a `TOTPAuthUserFilenameMode` directive and route
  every per-user path — the token file and the four state files, plus the tmp names derived from
  them — through `totp_user_filepath` (the token file by handing `read_user_config_pure` a path
  instead of a directory), while `r->user`/session/logs keep the raw username. `raw`
  keeps `is_alnum_str` and the current on-disk names byte-for-byte; `base32` encodes the UTF-8
  bytes with APR's standard RFC4648 alphabet (`APR_ENCODE_NOPADDING`). The full-path seam puts the
  state-file naming constants in `totp_core.c` so the unit harness proves the real paths and the
  sweep glob can be checked against the same constants.
- Likely touchpoints: `totp_core.{c,h}`, `mod_authn_totp.c`, `cmake/totp_defaults.h.in`,
  `CMakeLists.txt`, `test/unit/test_units.c`, `test/unit/abts/abts_tests.h`,
  `test/integration/conf/extra.conf.in`, `test/integration/t*.t`, `README.md`,
  `docs/FILEFORMAT.md`
- Depends: —
- Parallel-with: —

status: needs-human

## Evidence

Built to the plan in commit `215bf40` (15 files changed, 667 insertions, 41 deletions).
Pure logic (`totp_filename_mode`, `totp_filename_mode_from_token`,
`totp_default_filename_mode`, `is_valid_username_pure`, `totp_user_filename`,
`totp_user_filepath`, the suffix/cap constants) is in `totp_core.{c,h}`; the
directive, the config field and the eight rewritten per-user path sites are in
`mod_authn_totp.c`; the default is injected through the generated
`totp_defaults.h` (`cmake/totp_defaults.h.in` + `configure_file(@ONLY)` from
`TOTP_FILENAME_MODE`, which fails configure on anything but `raw`/`base32`).

- **Unit — pure encode/validate/path builders [auto] — PROVEN.** `G12_user_filename_mode`
  (7 ABTS cases: golden vectors, raw identity, base32 validator, raw validator,
  length caps, filepath suffixes, default-mode mapping) is green:
  `ctest --test-dir build -R '^unit$'` → `1/1 Test #1: unit ... Passed 0.01 sec`.
  Golden vectors include `alice@example.org -> MFWGSY3FIBSXQYLNOBWGKLTPOJTQ`,
  `t23email@example.org -> OQZDGZLNMFUWYQDFPBQW24DMMUXG64TH` and the 128-byte
  input → 205-char output bound. `expected_fail[]` in `test/unit/run_units.c:21`
  is `{ NULL }` — unchanged and genuinely empty.
- **Build default injection [auto] — PROVEN.** `cmake -S . -B /tmp/ufm-bad
  -DTOTP_FILENAME_MODE=bogus` fails configure with
  `TOTP_FILENAME_MODE must be 'raw' or 'base32' (got 'bogus')`. A
  `-DTOTP_FILENAME_MODE=base32` configure yields
  `#define TOTP_DEFAULT_FILENAME_MODE "base32"` in `totp_defaults.h` and its
  unit suite is green (`G12_default_mode` tracks the macro, never the literal).
- **Integration — email login, raw identity, cookie resume, hostile names [auto] — PROVEN**
  (privileged socket runner: full suite exit 0, 33.72 s, 31 test files, 1581+
  requests in `access_log`). `t23filename.t` passes: `t23email@example.org` →
  **200** twice (login + cookie resume) with the raw email as the authenticated
  identity in `access_log`, and `evil/slash` / `evil|pipe` → **401** (rejected by
  `is_valid_username_pure` before any file open). `t21configtest-formsize.t`
  passes **6/6** with `UFM1`/`UFM2` un-TODO'd and genuinely green, so configtest
  rejects a bogus mode naming the directive and accepts `Base32`
  case-insensitively.
- **Encoded-state-path artefact [auto] — PROVEN.** `test/integration/state/`
  contains `OQZDGZLNMFUWYQDFPBQW24DMMUXG64TH.{codes,lock,logins}` and **no**
  `t23email@example.org.*` — every per-user state path routes through the
  encoded basename while the identity stays raw. The raw-mode suite (all 30
  pre-existing files) stayed green unmodified, i.e. byte-identical.
- **Docs [auto] — PROVEN.** All five greps match: `TOTPAuthUserFilenameMode`,
  the `### TOTPAuthUserFilenameMode and per-user filenames` migration heading,
  `could not open user configuration file`, `TOTPAuthTokenDir/<base32(username)>`
  in `docs/FILEFORMAT.md`, and the `TOTPAuthUserFilenameMode base32` directive row.
- **Gate [auto] — PROVEN.** Unit gate green as above; `check-deb-packaging.sh`
  prints `check-deb-packaging: OK`. APR-only is enforced structurally:
  `totp_core` and `test_units` still receive only `${APR_INCLUDE_DIR}`
  (`${CMAKE_BINARY_DIR}` holds only the generated `totp_defaults.h`), and both
  targets compile and pass.

**Build-default injected lookup [human] — PENDING HUMAN.** The configure-time
macro half is agent-proven; the end-to-end half (a `-DTOTP_FILENAME_MODE=base32`
DSO installed, a `<Directory>` that omits the directive, an email user logging
in from its base32-named token file) needs a second built+installed DSO and a
live httpd. Tracked as MC2 in `docs/ristretto/manual-checks.md`.

review: resolved · rounds: 2 · open: 0 block, 1 note, 2 lean · trimmed: 1
tier: normal

Round 1 finding (fixed in place by the orchestrator, single file): the new
non-TODO `UFM2` configtest subtest asserted `rc==0`, but
`test/integration/t21configtest-formsize.t:28` resolved the DSO path from a
literal `<repo_root>` placeholder that never loads under httpd's ServerRoot
prefix. Fix: derive `$mod` absolutely from `abs_path(__FILE__)` + File::Spec,
and split the `<Location>` bodies onto separate lines (Apache's parser needs
`</Location>` on its own line). Round 2 resolved: `t21` passes 6/6 with
`UFM1`/`UFM2` un-TODO'd.

## Open findings
- `note · test/integration/t23filename.t · the suite proves the token path is base32 and REMOTE_USER raw, and (added in round 2) asserts state files land under the encoded basename via the on-disk artifact; a future refactor that changes the suffix constants should re-check that assertion · user cannot be harmed: code review confirmed all 8 path sites pass conf->user_filename_mode, and the state-dir artefact is now asserted.`
- `lean · mod_authn_totp.c:614-632 (+ :701-719, :790-806, :864-881) · each helper builds the per-user path twice (data file + .lock), re-running validation and base32 encoding twice per request · fix: compute the basename once via totp_user_filename and concat both suffixes. Left as-is: the cost is one extra base32 encode on a path that already does file I/O, and changing it at close adds regression risk for no user-visible gain.`
- `lean · docs/ristretto/manual-checks.md · MC2 (build-default injection) is the only remaining manual check; MC1 (configtest) and MC3 (integration) were dropped because the socket runner proved them automatically once the $mod path was fixed.`
