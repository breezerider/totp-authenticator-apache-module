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
  - `libexec/provision-totp-user` CLI: `--data-dir`, `--users-dir`, `--state-dir`,
    `--filename-mode raw|base32`, `--username`, `--password`, `--secret`, `--issuer`,
    `--htpasswd` / `--no-htpasswd`, `--scratch N`, `--force`, `--dry-run`, `--qr`,
    `--qr-out`, `--version`
  - env `FILENAME_MODE` (script default for `--filename-mode`)
  - CMake cache vars: `TOTP_DISTRO_FAMILY`, `TOTP_FILENAME_MODE`, `TOTP_DATA_DIR`,
    `TOTP_APACHE_USER`, `TOTP_APACHE_GROUP`, `TOTP_ISSUER`, `TOTP_HTPASSWD_NAME`
- Consumes: `user-filename-mode`'s `Provides:` — the encoding contract (standard RFC4648 base32
  over the username's UTF-8 bytes, `A–Z2–7`, `APR_ENCODE_NOPADDING`), the mode-dependent
  validation contract (`raw` `[A-Za-z0-9]` cap 192; `base32` `[A-Za-z0-9@._+-]` cap 128 + hard
  rejects), and the `TOTPAuthUserFilenameMode` directive name/semantics. This is a subset of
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
  - Default `TOTP_FILENAME_MODE` / `--filename-mode` is `raw` -> parity with the module directive.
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
  - U1 — distro defaults module `cmake/TotpDistroDefaults.cmake`: `/etc/os-release` detection + cache vars (`TOTP_DISTRO_FAMILY`, `TOTP_FILENAME_MODE`, `TOTP_DATA_DIR`, `TOTP_APACHE_USER`, `TOTP_APACHE_GROUP`, `TOTP_ISSUER`, `TOTP_HTPASSWD_NAME`) + derived users/state dirs and owners.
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

status: planned
