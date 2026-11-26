# user-provision-script — Provisioning script + distro-injected build defaults

## Spec
- Source: idea
- Flight: email-usernames
- Goal: Ship a `libexec/provision-totp-user` tool that creates a user's token file (and
  optionally the MFA htpasswd entry and a QR code) under the filename the module will look up,
  with distro-appropriate defaults injected at build time.

## Contract
- Acceptance:
  - [auto] Build — `configure_file(... @ONLY)` produces a runnable `provision-totp-user` whose
    injected defaults match the resolved CMake vars for a given `TOTP_DISTRO_FAMILY`; two
    configure runs (`debian`, `rhel`) yield the correct Apache user/data-dir per family.
  - [auto] Script test — `provision-totp-user --dry-run` prints the resolved plan and writes
    nothing; a real run creates `<users>/<basename>` with the exact token-file shape, and a
    second run without `--force` exits non-zero while `--force` writes a `.bak`.
  - [auto] Script test — base32 golden vectors produce the same basenames as the module
    (`alice@example.org -> MFWGSY3FIBSXQYLNOBWGKLTPOJTQ`); the mode-dependent validator matches
    the module: `raw` = `[A-Za-z0-9]` cap 192, `base32` = `[A-Za-z0-9@._+-]` cap 128 with the
    hard rejects (`/`, `\`, NUL, `|`, CR, LF, control bytes, `.`/`..`, leading `.`, whitespace,
    bytes >= 0x80).
  - [auto] Script test — otpauth URI has the configured issuer and a percent-encoded label;
    `FILENAME_MODE` precedence is `--filename-mode > env FILENAME_MODE > configured default`.
  - [auto] Shared default — one configure with `-DTOTP_FILENAME_MODE=base32` yields a generated
    script whose default is `base32` **and** a `totp_defaults.h` whose
    `TOTP_DEFAULT_FILENAME_MODE` is `base32`; a default configure yields `raw` on both sides.
    Proves the C module default and the script default cannot drift.
  - [auto] Packaging (host-side) — `check-deb-packaging.sh` (runs configure + host unit gate, no
    Docker) passes with the generated `provision-totp-user` present in the build tree and the
    injected defaults greppable; it still exits 0.
  - [auto] Delegation (static) — `deploy-totp-debian.sh` invokes the installed
    `provision-totp-user` for the token file, contains no inline secret-generation/token write,
    takes a filename mode (default `raw`), and emits a matching `TOTPAuthUserFilenameMode` into
    the site config it writes; proven by the script test grep (U5) and `check-deb-packaging.sh`.
  - [human] Packaging (artifact) — the built `.deb` ships `usr/libexec/provision-totp-user` and
    `verify-deb.sh` passes on it; building the `.deb` needs `dpkg-buildpackage` / the Docker
    harness, neither available in the agent environment.
  - [human] Harness end-to-end — the Docker packaging harness installs the `.deb`, runs the
    delegated `deploy-totp-debian.sh`, and serves a valid TOTP login for the provisioned user;
    the agent environment has no usable Docker daemon.
- Provides:
  - `libexec/provision-totp-user` CLI, generated from `cmake/provision-totp-user.pl.in` and
    installed to `${CMAKE_INSTALL_LIBEXECDIR}`: `--data-dir`, `--users-dir`, `--state-dir`,
    `--filename-mode raw|base32`, `--username`, `--password`, `--secret`, `--issuer`,
    `--htpasswd` / `--no-htpasswd`, `--scratch N`, `--force`, `--dry-run`, `--qr`,
    `--qr-out`, `--version`, `--help`/`-h`
  - env `FILENAME_MODE` (script default for `--filename-mode`)
  - CMake cache vars: `TOTP_DISTRO_FAMILY` (`auto|debian|rhel|suse|fallback`, auto from
    `/etc/os-release`, unknown -> `fallback`), `TOTP_DATA_DIR`, `TOTP_APACHE_USER`,
    `TOTP_APACHE_GROUP`, `TOTP_ISSUER`, `TOTP_HTPASSWD_NAME`, plus the configure-time internal
    `TOTP_RESOLVED_DISTRO_FAMILY` the template is rendered from (consumes `TOTP_FILENAME_MODE`
    from `user-filename-mode`; does not declare it)
  - `debian/rules` pins `-DTOTP_DISTRO_FAMILY=debian`; the `.install` manifest ships
    `usr/libexec/provision-totp-user`; `debian/control` `Recommends: apache2-utils` (for
    `--htpasswd`)
  - exit codes: `0` ok, `1` operator input error, `2` refused / environment error (existing
    token file without `--force`, missing tool, broken generated constants)
- Consumes: `user-filename-mode`'s `Provides:` — the encoding contract (standard RFC4648 base32
  over the username's UTF-8 bytes, `A–Z2–7`, `APR_ENCODE_NOPADDING`), the mode-dependent
  validation contract (`raw` `[A-Za-z0-9]` cap 192; `base32` `[A-Za-z0-9@._+-]` cap 128 + hard
  rejects), the `TOTPAuthUserFilenameMode` directive name/semantics, and the **`TOTP_FILENAME_MODE`
  cache var / `TOTP_DEFAULT_FILENAME_MODE`** shared default. This is a subset of
  `user-filename-mode`'s `Provides:`.
- Decisions:
  - Template file is `cmake/provision-totp-user.pl.in` rendered by `configure_file(... @ONLY)`
    -> distro defaults injected at build, no runtime guess.
  - Install destination is `${CMAKE_INSTALL_LIBEXECDIR}` via `include(GNUInstallDirs)` -> user
    directive; resolves to `libexec` (rel) / `/usr/libexec` under `prefix=/usr`.
  - Debian defaults mirror the sample layout: `TOTP_DATA_DIR=/var/lib/totp`,
    Apache user/group `www-data`, users `root:www-data`, state `www-data:www-data` -> matches the
    documented Debian example.
  - `deploy-totp-debian.sh` (a git-tracked Docker packaging-harness fixture, run by the Dockerfile
    after `dpkg -i`) delegates per-user token creation to the installed `provision-totp-user`: it
    drops its inline secret-generation + token-file write, and passes the filename mode (default
    `raw`) through. It writes its site config with a matching `TOTPAuthUserFilenameMode`, or the
    site and the provisioning script would disagree -> the emitted mode and the passed mode come
    from the same variable. This makes the harness the end-to-end proof that the installed script
    is wired and callable. The script's own site/permissions/`a2ensite` responsibilities stay.
  - The `deploy`→`provision` delegation lives in the same change as the packaging route -> the
    Docker harness is the integration test for the script; `FILENAME_MODE` (script env) and the
    mode passed by the deploy script are the same knob.
  - `TOTP_FILENAME_MODE` is a **shared** cache var, owned by `cmake/totp_defaults.h.in` in `user-filename-mode`: it generates the module's `TOTP_DEFAULT_FILENAME_MODE` **and** injects this script's default, so the two cannot drift. This feature must **reuse** that variable and must not define a second one -> a packager sets it once and both sides move together.
  - Default `TOTP_FILENAME_MODE` / `--filename-mode` is `raw` (the cache var's default) -> parity with the module directive, enforced by construction rather than by convention.
  - Version stays `1.1.0`: this feature does not touch `CMakeLists.txt`/`debian/changelog` version -> the `.deb` name, `verify-deb.sh`, and the Docker version pins are unaffected, and the `1.2.0` bump is deferred to the release chore.
  - Identity vs filename split mirrors the module: the token file (and any state file) uses the **mode-encoded** basename, while the htpasswd entry username, the otpauth label, and the printed `username` use the **raw** username -> the module looks up files by encoded name but authenticates/forwards the raw identity.
  - Script is a **second implementation** of the module's filename rule -> golden-vector test is
    the contract that keeps the two from drifting.
  - Perl stdlib-only by default (inline base32 encode, inline percent-encode, `Getopt::Long`)
    -> mirrors the shell script's inline-Perl style; `qrencode`, `htpasswd`,
    `Digest::HMAC_SHA1` are all optional/degradable.
  - No code change to the C module from this feature; any divergence found by the golden-vector
    test is fixed in whichever side is wrong -> keeps the two features independently shippable.
  - Distro families and their defaults: `debian` -> `/var/lib/totp`, `www-data`/`www-data`; `rhel` -> `/var/lib/totp`, `apache`/`apache`; `suse` -> `/var/lib/totp`, `wwwrun`/`www`; `fallback` -> Debian defaults. `TOTP_DISTRO_FAMILY` auto-detected from `/etc/os-release` ID/ID_LIKE and overridable -> packagers pin it in a chroot rather than rely on host detection.
  - `configure_file(@ONLY)` hazard: undefined `@word@` sequences become empty, so the template must be audited for stray `@word@` (Perl arrays like `@ARGV` have no trailing `@` and are safe); if the audit proves noisy, split the injected values into a small plain `provision-totp-user.conf.in` -> recorded as an implementation choice, not a contract.
  - Packaging route for a generated file: the existing `debian/libapache2-mod-authn-totp.install` suppresses dh auto-install, so the generated script is either listed there or that file is dropped in favour of auto-install -> decided at build time; `verify-deb.sh` asserts the final location either way.
  - `--filename-mode` values are matched case-insensitively and validated against exactly `raw|base32` -> consistent with the module directive.
- Units:
  - U1 — distro defaults module `cmake/TotpDistroDefaults.cmake`: `/etc/os-release` detection + cache vars (`TOTP_DISTRO_FAMILY`, `TOTP_DATA_DIR`, `TOTP_APACHE_USER`, `TOTP_APACHE_GROUP`, `TOTP_ISSUER`, `TOTP_HTPASSWD_NAME`) + derived users/state dirs and owners. It must **not** declare `TOTP_FILENAME_MODE` — that var is owned by `user-filename-mode`'s `cmake/totp_defaults.h.in`; read it, never redefine it.
  - U2 — template `cmake/provision-totp-user.pl.in` + `configure_file(@ONLY)` in `CMakeLists.txt`; `include(GNUInstallDirs)` + `install(PROGRAMS ...)` to `${CMAKE_INSTALL_LIBEXECDIR}`.
  - U3 — script body: argument parsing, mode-dependent validation, inline base32/percent-encode, token-file write with `.bak`/`--force`, optional htpasswd, optional QR (`qrencode`), otpauth URI, report block, `--dry-run`, `--version`.
  - U4 — packaging: `debian/rules` pins `TOTP_DISTRO_FAMILY=debian`; wire the generated file into the install route; extend `check-deb-packaging.sh` (host-side) and `verify-deb.sh` (artifact-side, `.deb` path unchanged at `1.1.0` for this feature). No version bump — that is a separate release chore, which owns the `1.1.0`→`1.2.0` pin sweep listed in `user-filename-mode`'s `Decisions:`.
  - U6 — delegate: rewrite `deploy-totp-debian.sh` to call the installed `provision-totp-user` for the user's token file (drop the inline secret/token write), add a `FILENAME_MODE` variable, and keep site/permissions/`a2ensite`; the Docker harness exercises it in U5's image build.
  - U5 — script tests `test/packaging/t/provision.t`: golden vectors, validator table, token-file shape, idempotency/`--force`, URI + `FILENAME_MODE` precedence, dry-run, and a grep that `deploy-totp-debian.sh` no longer writes the token file itself but invokes `provision-totp-user`.
- Manual-Checks:
  - proves · the built `.deb` ships `usr/libexec/provision-totp-user` and `verify-deb.sh` passes on it · `dpkg-buildpackage` / the Docker harness are not available in the agent environment · build the `.deb` (host `dpkg-buildpackage -b -us -uc` or the `test/packaging` Docker harness) and run `verify-deb.sh` on the artifact.
  - proves · the Docker harness installs the `.deb`, runs the delegated `deploy-totp-debian.sh`, and serves a valid TOTP login for the provisioned user · no usable Docker daemon in the agent environment · `docker compose -f test/packaging/docker-compose.yml build`, then run the `deb-build` service and confirm the provisioned user logs in.
- Blockers: —

## Approach
- Strategy: template the script so distro defaults are injected at configure time (Debian mirrors the documented sample layout), then install it to `libexec`. The script recomputes the module's mode-dependent filename/validation rules in Perl — stdlib-only, degradable optional tools — and the golden-vector/mode-table tests are what keep the two implementations honest. No C-side change: if the test finds drift, the wrong side is corrected in its own feature.
- No `easy` label: the contract is concrete but the `configure_file` template and packaging-route choices still carry real decisions for a planner.
  - Likely touchpoints: `cmake/TotpDistroDefaults.cmake`, `cmake/provision-totp-user.pl.in`,
  `CMakeLists.txt`, `debian/rules`, `debian/libapache2-mod-authn-totp.install`,
  `test/packaging/{deploy-totp-debian.sh,Dockerfile,docker-compose.yml,check-deb-packaging.sh,verify-deb.sh}`,
  `test/packaging/t/provision.t`, `docs/examples/debian/README.md`
- Depends: user-filename-mode
- Parallel-with: —

status: needs-human

## Evidence

Built to the plan in commit `c27ab23` (11 files changed, 1139 insertions, 21
deletions): `cmake/TotpDistroDefaults.cmake` (new) resolves the family and the
cache vars, `cmake/provision-totp-user.pl.in` (new) is rendered by
`configure_file(@ONLY)` into the installable CLI, and `test/packaging/t/provision.t`
(new) is the behaviour suite. `CMakeLists.txt` includes the defaults module,
uses `GNUInstallDirs` and installs the script to `libexec`; `debian/rules` pins
`TOTP_DISTRO_FAMILY=debian`, the `.install` manifest ships `usr/libexec/provision-totp-user`,
and `debian/control` recommends `apache2-utils`. `deploy-totp-debian.sh` now
delegates to the installed CLI and emits a matching `TOTPAuthUserFilenameMode`;
`check-deb-packaging.sh` and `verify-deb.sh` assert the script ships executable
with the pinned family.

- **Build — injected defaults per family [auto] — PROVEN.** `test/packaging/t/provision.t`
  configures a throwaway build dir per family and reads the rendered script:
  `debian` -> `www-data`/`www-data`, `rhel` -> `apache`/`apache`, `suse` ->
  `wwwrun`/`www`, all `/var/lib/totp`; each asserts `DISTRO_FAMILY_CFG` equals
  the resolved family. `-DTOTP_DISTRO_FAMILY=bogus` fails configure with
  `TOTP_DISTRO_FAMILY must be auto, debian, rhel, suse or fallback`. A no-override
  configure auto-detects; on this host it resolves `suse` (`build/provision-totp-user:15`),
  and an explicit `-DTOTP_DISTRO_FAMILY=debian` yields `www-data` / `/var/lib/totp`
  — matching the shell script's assumptions.
- **Script behaviour [auto] — PROVEN.** `prove -I test/packaging/t test/packaging/t/provision.t`
  -> `Result: PASS`, 145 tests, ~6s. Covers: `--dry-run` writes nothing and prints
  the resolved path; a real run writes the exact five-line token shape
  (secret, `" RATE_LIMIT 5 300`, `" WINDOW_SIZE 1`, two 8-digit scratch codes,
  trailing newline) at mode 0640 with the state dir at 0750; a second run without
  `--force` exits 2 leaving the file and a `.bak` untouched, `--force` writes the
  pre-existing bytes to `.bak`; otpauth URI has the percent-encoded label,
  configured issuer and explicit `SHA1`/`6`/`30`; `FILENAME_MODE` precedence is
  `--filename-mode > env > configured default`, values matched case-insensitively;
  `--secret` RFC4648 validation, `--scratch` 0..10 cap, `--password` implies
  `--htpasswd` and conflicts with `--no-htpasswd`.
- **Golden vectors / validator parity [auto] — PROVEN.** The `G12` basenames are
  reproduced by the Perl encoder through `--dry-run`: `alice@example.org ->
  MFWGSY3FIBSXQYLNOBWGKLTPOJTQ`, `t23email@example.org ->
  OQZDGZLNMFUWYQDFPBQW24DMMUXG64TH`, `user+tag@sub.example.com`,
  `a.b+c-d_e@f`, `Alice`, `testuser`, and raw `alice -> alice`. The reject table
  includes the 23 punctuation cases (`a#b`, `a!b`, `a'b`, ...) that exposed the
  numeric-vs-string drift — with `chr($c) =~ m{[A-Za-z0-9\@._+\-]}`, a byte
  compared as a NUMBER stringified its decimal value and matched `[0-9]`, so
  those inputs passed the script but are rejected by `totp_core.c:61-66`; each
  of the 23 is genuinely red against the old expression. Boundary acceptance
  (`raw` 192, `base32` 128) and the hard reject classes (slash, backslash, pipe,
  CR/LF/tab/space, `..`, `.`, leading dot, bytes >= 0x80, over-length) are
  asserted too.
- **Shared default [auto] — PROVEN.** One `-DTOTP_FILENAME_MODE=base32` configure
  yields `FILENAME_MODE_CFG => 'base32'` in the script **and**
  `#define TOTP_DEFAULT_FILENAME_MODE "base32"` in `totp_defaults.h`; a default
  configure yields `raw` on both sides. Both are read from the same configure,
  so the C module default and the script default cannot drift by construction.
- **Install destination [auto] — PROVEN.** A `-DCMAKE_INSTALL_PREFIX=/usr`
  configure with `DESTDIR` stages `<prefix>/libexec/provision-totp-user`,
  executable — the test asserts both after `cmake --install`.
- **Packaging (host-side) [auto] — PROVEN.** `./test/packaging/check-deb-packaging.sh`
  -> `check-deb-packaging: OK`: it asserts `build/provision-totp-user` exists and
  is executable, `DISTRO_FAMILY_CFG`/`FILENAME_MODE_CFG` are known values,
  `perl -c` passes, the `.install` manifest ships the script, and the whole
  `test/packaging/t/provision.t` suite passes as part of the gate.
- **Delegation (static) [auto] — PROVEN.** Section 16 of `provision.t` asserts
  `deploy-totp-debian.sh` defines `PROVISION_TOTP_USER` with the `/usr/libexec`
  default, passes `--filename-mode "$FILENAME_MODE"`, emits
  `TOTPAuthUserFilenameMode ${FILENAME_MODE}`, defaults the mode to `raw`, and
  contains no inline token write, secret generation, base32 alphabet, or
  `htpasswd -bc`.
- **Unit gate [auto] — PROVEN.** `ctest --test-dir build -R '^unit$'` ->
  `1/1 ... Passed`. No C source changed by this feature.
- **Integration regression gate [auto] — PROVEN.** Full integration suite via
  the privileged socket runner: exit 0, 33.72s — no regression from the new
  CMake include or the `.install`/`debian/rules` edits.
- **Review fixes (round 1 -> round 2) — PROVEN.** Three blockers fixed: the
  base32 numeric-comparison drift (above), the host-pinned auto-detect assertion
  (widened to `(debian|rhel|suse|fallback)` so it proves "configure does not
  fail" rather than the host's family; per-family behaviour is proved by the
  explicit `-DTOTP_DISTRO_FAMILY` tests), and the `--qr-out` world-readable
  secret (`chmod 0640` before the chown). Notes fixed: `ensure_dir` failure now
  exits 2, the `--force` refusal moved before directory creation (a failed run
  leaves the filesystem untouched), and CMake rejects `'`/`\`/newline in values
  embedded in Perl literals. Leans applied: removed the dead `dirname`/`slurp`
  helpers, the unused `TOTP_USERS_DIR`/`TOTP_STATE_DIR` vars, and two redundant
  test assertions. Round 2 re-review: `review: clean` — all three blocks verified
  fixed, no new blocks.

**Packaging (artifact) [human] — PENDING HUMAN.** The built `.deb` shipping
`usr/libexec/provision-totp-user` and `verify-deb.sh` passing on it needs
`dpkg-buildpackage` or the Docker harness, neither available here. Tracked as
manual-check 1 in `docs/ristretto/manual-checks.md`.

**Harness end-to-end [human] — PENDING HUMAN.** The Docker harness installing
the `.deb`, running the delegated `deploy-totp-debian.sh`, and serving a valid
form-login for the provisioned user needs a usable Docker daemon, unavailable
here. Tracked as manual-check 2 in `docs/ristretto/manual-checks.md`.

This is the last feature in the `email-usernames` flight. Its sibling
`user-filename-mode` (commit `215bf40`) still has its own **MC2 build-default
injection** manual check pending — a `-DTOTP_FILENAME_MODE=base32` DSO installed
with a directive-omitting `<Directory>` logging an email user in from its
base32-named token file. This feature consumes that shared default and does not
close it; the flight therefore ends with three pending manual checks when both
rows are read together.

review: resolved · rounds: 2 · open: 0 block, 3 note, 4 lean · trimmed: 3
tier: normal

## Open findings
- `note · cmake/provision-totp-user.pl.in · the script is a second implementation of the module's filename and validation rules; the golden-vector and punctuation tables in test/packaging/t/provision.t are the only thing keeping it honest, and a future change to TOTP_SUFFIX_* / the whitelist / the caps must be mirrored in both places · user cannot be harmed while the tables are green (they are), but the duplication is the standing risk.`
- `note · test/packaging/t/provision.t · the auto-detect assertion now accepts any of the four families, so it proves "configure does not fail" rather than "the correct family was detected"; the per-family behaviour is proved separately by the explicit -DTOTP_DISTRO_FAMILY tests.`
- `note · cmake/provision-totp-user.pl.in · packager-supplied values are now rejected at configure time if they contain a quote, backslash or newline, but the validation is a deny-list; a value containing e.g. a null byte or a Perl-special sequence would still be embedded verbatim. Build-time only, and CMake itself rejects nulls in cache values.`
- `lean · cmake/provision-totp-user.pl.in · --qr-out shells out to qrencode for a PNG the operator almost always wants as a file; an in-process QR encoder would drop the runtime dependency, but qrencode is ubiquitous and the code falls back cleanly when it is absent.`
- `lean · test/packaging/t/provision.t · several configure_script() calls each run a full CMake configure, so the test file takes ~6s; a single shared configure fixture would be faster but would couple the shared-default assertions together.`
- `lean · cmake/TotpDistroDefaults.cmake · the family regexes are tuned to the distro names seen in /etc/os-release today (debian/ubuntu, rhel/fedora/centos/rocky/almalinux/ol, opensuse*/sles/sle-micro/suse); an unrecognised ID silently becomes fallback rather than warning.`
- `lean · test/packaging/deploy-totp-debian.sh · the token-file path is recovered by parsing the provisioner's human-readable report with sed, which couples the harness to the report layout; printing a machine-readable line (or accepting --token-file-out) would be more robust.`
