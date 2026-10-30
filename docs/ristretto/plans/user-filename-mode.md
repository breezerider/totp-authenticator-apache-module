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
  - [auto] Gate — unit gate green (`expected_fail[]` unchanged); `check-A-standalone.sh` still
    exits 0 (`totp_core.c` remains APR-only); `check-deb-packaging.sh` still exits 0.
- Provides:
  - directive `TOTPAuthUserFilenameMode raw|base32` (`OR_AUTHCFG`, default `raw`)
  - enum `totp_filename_mode { TOTP_FILENAME_RAW, TOTP_FILENAME_BASE32 }`
  - `const char *totp_user_filepath(apr_pool_t *pool, const char *dir, const char *suffix, const char *username, totp_filename_mode mode, totp_log_fn log, void *log_ctx)` — returns the full per-user path (`dir` + encoded-or-raw basename + `suffix`) or NULL on invalid; one pure path builder for every per-user file (token file, `.codes`, `.lock`, `.logins`, `.scratch-consumed`)
  - `const char *totp_user_filename(apr_pool_t *pool, const char *username, totp_filename_mode mode, totp_log_fn log, void *log_ctx)` — the basename half of the above, exposed for the encoding contract and tests
  - `bool is_valid_username_pure(const char *val, totp_filename_mode mode)` — the mode-dependent username gate (includes the mode-dependent length cap)
  - encoding contract (consumed by `user-provision-script`): **standard RFC4648 base32 over the
    username's UTF-8 bytes, alphabet `A–Z2–7`, `APR_ENCODE_NOPADDING`**
  - validation contract (consumed by `user-provision-script`): `raw` = `[A-Za-z0-9]`, cap 192;
    `base32` = `[A-Za-z0-9@._+-]` with hard rejects (`/`, `\`, NUL, `|`, CR, LF, control bytes,
    `.`/`..`, leading `.`, whitespace, bytes >= 0x80), cap 128
- Consumes: —
- Decisions:
  - Directive name is exactly `TOTPAuthUserFilenameMode` (user-stated) -> spelled verbatim across code, README, configtest.
  - Accepted values `raw` and `base32`, default `raw` -> preserves 1.1.0 behaviour with no config change.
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
  - Seam shape is the **full-path** helper `totp_user_filepath()`: the path-format strings (`.codes`, `.lock`, `.logins`, `.scratch-consumed`, tmp suffix) move into `totp_core.c` so the real per-user paths are unit-provable with no Apache -> chosen over a basename-only helper despite larger call-site churn. `read_user_config_pure` takes the mode/helper so the token path is encoded too. The sweep glob and tmp-naming conventions are re-verified against the same constants so `totp_core.c` stays the single source of truth for state-file names.
  - The `1.2.0` version bump is NOT part of this feature: the repo treats release bumps as a separate `chore(release)`. When that chore runs (target `1.2.0`), it must move every `1.1.0` pin together — `CMakeLists.txt` `project()` VERSION, `debian/changelog`, `test/packaging/Dockerfile` `_1.1.0_` globs (x2), `test/packaging/docker-compose.yml` image tag, `test/packaging/check-deb-packaging.sh` version grep, `docs/examples/debian/README.md` install path — or `check-deb-packaging.sh` fails on the stale grep.
  - Config inheritance: `TOTPAuthUserFilenameMode` is `OR_AUTHCFG` with the module's existing default-override merge (dir merger is NULL) -> an unset `<Directory>` is `raw`; Directories may use different modes and each Directory's per-user files stay in that mode. Mixed modes for one user across Directories are the operator's responsibility.
  - The MFA / form-login path shares the same gate and mode as the Basic path (both go through `authn_totp_check_password`) -> an email `httpd_username` works there too; no separate ruling.
  - Locale/encoding dimension: the accepted `base32` input is ASCII-only by the whitelist and encoded as UTF-8 bytes for the filepath -> identical on every platform, no locale-dependent behaviour. `raw` mode stays ASCII alnum.
  - Ownership / tenancy dimension: does not apply — usernames are the only identity axis; files remain per-username and share `stateDir` as today.
  - The parse-time `stateDir` registry (state-dir-sweep) is unaffected -> the directive does not change stateDir resolution or the sweep match set.
- Units:
  - U1 — pure core: add `totp_filename_mode`, `is_valid_username_pure`, `totp_user_filename`, `totp_user_filepath` to `totp_core.{c,h}` with the mode-dependent whitelist and caps; unit suites (validator + golden vectors + filepath suffixes). `expected_fail[]` unchanged.
  - U2 — directive wiring: `user_filename_mode` field on `totp_auth_config_rec`, default `raw`, `set_totp_user_filename_mode` handler (named configtest error for a bad value), `authn_totp_cmds[]` entry.
  - U3 — path routing: route the token path (`read_user_config_pure`) and all four state paths + tmp naming through `totp_user_filepath`; keep `r->user`/session/logs on the raw username.
  - U4 — integration: email fixture + dedicated `TOTPAuthUserFilenameMode base32` Directory; assert 200 + `REMOTE_USER` = email + cookie resume; assert `/` and `|` usernames -> 401; confirm existing `raw` suite green.
  - U5 — docs: README directive table + email example + byte-identity/length/case-sensitive-FS notes; `docs/FILEFORMAT.md` filename-verbatim note. No version bump (separate release chore).
- Manual-Checks: —
- Blockers: —

## Approach
- Strategy: add one enum + three pure functions to `totp_core.c` (`is_valid_username_pure`,
  `totp_user_filename`, `totp_user_filepath`) that own both the mode-dependent validation and the
  path-format strings; teach `mod_authn_totp.c` a `TOTPAuthUserFilenameMode` directive and route
  every per-user path — the token file and the four state files, plus the tmp names derived from
  them — through `totp_user_filepath`, while `r->user`/session/logs keep the raw username. `raw`
  keeps `is_alnum_str` and the current on-disk names byte-for-byte; `base32` encodes the UTF-8
  bytes with APR's standard RFC4648 alphabet (`APR_ENCODE_NOPADDING`). The full-path seam puts the
  state-file naming constants in `totp_core.c` so the unit harness proves the real paths and the
  sweep glob can be checked against the same constants.
- Likely touchpoints: `totp_core.{c,h}`, `mod_authn_totp.c`, `test/unit/test_units.c`,
  `test/unit/abts/abts_tests.h`, `test/integration/conf/extra.conf.in`,
  `test/integration/t*.t`, `README.md`, `docs/FILEFORMAT.md`
- Depends: —
- Parallel-with: —

status: planned
