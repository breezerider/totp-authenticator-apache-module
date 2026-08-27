# deb-packaging — Debian packaging for mod_authn_totp

## Spec
- Source: idea (user: "prep deb packaging plan"; basis: `docs/debian-packaging-evaluation.md`)
- Flight: debian-pkg
- Goal: Produce a Debian `debian/` packaging tree for `mod_authn_totp` following the `libapache2-mod-tile` `dh-apache2` + CMake template. The `debian/` files are the deliverable and must be ready for a real `debuild`/`dpkg-buildpackage` build; a Docker build is the automated proof (test harness only), never a Docker-specific shaping of the files.

## Contract
- Acceptance:
  - [auto] CMake: `TOTP_ENABLE_INTEGRATION_TESTS` option exists and gates `integration` CTest registration; default ON.
  - [auto] CMake: `project()` declares `VERSION 1.0.0`, and the CMake build still passes (build DSO + run unit suite) without an Apache/httpd dependency.
  - [auto] Docker test-harness build produces a `libapache2-mod-authn-totp_1.0.0_*.deb` containing `/usr/lib/apache2/modules/mod_authn_totp.so`, the `LoadModule authn_totp_module` line in `/etc/apache2/mods-available/authn_totp.load`, and the fresh-install auto-enable postinst wiring.
  - [auto] Integration tests are skipped in the package build (build succeeds without a live httpd) while the unit suite runs.
  - [human] `dpkg-buildpackage`/`debuild` on a plain Debian/Ubuntu host (no Docker) builds the same `.deb` from the committed `debian/` files — proving the files are real-build-ready, not Docker-shaped.
  - [human] Installing the built `.deb` on a host with Apache auto-enables the module: `a2enmod authn_totp` state is active (`/etc/apache2/mods-enabled/authn_totp.*` symlinks present) and `apachectl -t` passes.
- Provides:
  - `debian/` tree: `control`, `rules`, `changelog` (1.0.0), `copyright`, `source/format` (`3.0 (native)`), `libapache2-mod-authn-totp.apache2`, `authn_totp.load`.
  - `debian/libapache2-mod-authn-totp.postinst` / `.prerm` — auto-enable/disable via `apache2_invoke`, fresh-install-only guard (mod-tile-style, option A).
  - `debian/libapache2-mod-authn-totp.docs` → `README.md` (shipped to `/usr/share/doc/`).
  - `CMakeLists.txt` changes: `project(mod_authn_totp VERSION 1.0.0 LANGUAGES C)`; new `option(TOTP_ENABLE_INTEGRATION_TESTS ...)` (default ON) gating the `integration` CTest test.
  - `AGENTS.md` — "Debian packaging — CMake gate proof" section documenting `scripts/check-deb-packaging.sh`.
  - `.dockerignore` — excludes stale debian/CMake build residue so the harness `COPY .` stays clean.
  - Docker test harness (build/run, not packaged): emits `libapache2-mod-authn-totp_*.deb`.
- Consumes: —
- Decisions:
  - Docker build is the **test harness only**; the `debian/` files must be real-build-ready (valid for `dpkg-buildpackage`/`debuild` on a proper Debian host) and must not be shaped to suit Docker.
  - Version: project is feature-complete at 1.0 → `project(... VERSION 1.0.0 ...)` in CMake and `debian/changelog` entry `(1.0.0)` (native format forbids a Debian revision).
  - Source format: `3.0 (native)` — version kept only in `debian/changelog`; no orig-tarball flow, `watch`, `gbp.conf`, or `get-orig-source` (consistent with eval §5.6: private/local package, not a Debian-archive upload).
  - Test policy (from eval): unit suite runs and fails the build on failure; integration suite skipped via the CMake option.
  - Auto-enable: mod-tile-style — module auto-enabled on fresh install only (guard: `apache2_invoke enmod authn_totp` only when no prior version), never clobbered on upgrade.
  - Maintainer/Upstream-Contact/Homepage from `git config`: `Oleksandr Ostrenko <oleksandr@ostrenko.dev>`, Homepage `https://github.com/breezerider/totp-authenticator-apache-module`.
  - Docs: ship `README.md` via `libapache2-mod-authn-totp.docs` (eval §5.5, matches mod-tile). The Apache XML/XSLT documentation pipeline (`modulesynopsis.dtd`, `manual.en.xsl`, Ant/Xalan) is **out of scope** — deferred as a separate prep-later feature; README.md's directive table already carries the module-doc substance, and a third-party module has no httpd.apache.org presence to gain from the XML convention.
- Units:
  - CMake: add `VERSION 1.0.0` to `project()` and new `option(TOTP_ENABLE_INTEGRATION_TESTS ...)` gating the `integration` CTest registration inside `if(BUILD_TESTING)`; unit suite still passes.
  - `debian/control` + `debian/rules`: `dh $@ --buildsystem=cmake`, `hardening=+all`, Build-Depends (`apache2`, `apache2-dev`, `debhelper-compat (= 13)`, `dh-apache2`, `dh-sequence-apache2`, `cmake`, `libapr1-dev`), Maintainer/Homepage from git config, `override_dh_auto_configure -DTOTP_ENABLE_INTEGRATION_TESTS=OFF`.
  - Module wiring: `libapache2-mod-authn-totp.apache2` (mod DSO + load file), `authn_totp.load` (`LoadModule authn_totp_module`), `postinst`/`prerm` auto-enable/disable (fresh-install-only).
  - Metadata: `changelog` (1.0.0, `3.0 (native)` implied), `copyright` (Apache-2.0, three Files stanzas), `source/format` (`3.0 (native)`), `docs` (`README.md`).
  - Docker test harness: image with Debian build toolchain + `dh-apache2`, runs `dpkg-buildpackage`, emits + checks the `.deb`.
  - Gate proof: `dh_auto_test` runs unit suite and fails on unit failure; `-DTOTP_ENABLE_INTEGRATION_TESTS=OFF` makes the build pass with no live httpd.
- Manual-Checks:
  - proves · real-build-ready criterion `[human]` · plain Debian/Ubuntu host with build toolchain (no Docker) · `dpkg-buildpackage -b` on the committed `debian/` succeeds and emits `libapache2-mod-authn-totp_1.0.0_*.deb` — proves the files are not Docker-shaped.
  - proves · postinst auto-enable (AC3 wiring) criterion `[human]` · Debian/Ubuntu host with Apache installed · `apt install`/`dpkg -i` the built `.deb`, then confirm `a2enmod authn_totp` state landed (symlink present in `/etc/apache2/mods-enabled/`) and `apachectl -t` passes — proves the fresh-install auto-enable actually works, not just that the wiring text exists in the package.
- Blockers: —

## Approach
- Strategy: mirror mod-tile's `dh --buildsystem=cmake` + `dh-apache2` pattern,
  trimmed to a single module package. First adjust the build system (version +
  integration-test gate), then author the `debian/` files, then prove with a
  Docker image carrying the Debian build toolchain that runs `dpkg-buildpackage`
  and emits the `.deb`. The Docker recipe mirrors what a real Debian host would
  run, so the same files pass both proofs.
- Likely touchpoints: `CMakeLists.txt`, `debian/`, `docs/ristretto/roadmap.md`, `docs/ristretto/manual-checks.md`
- Depends: —
- Parallel-with: —

status: planned

status: needs-human

## Evidence

All CMake-side auto criteria proven green; `.deb`-artifact proof waits on a
human host/Docker env.

- **AC-auto-1/2/4 (CMake + option + build passes)**: `scripts/check-deb-packaging.sh`
  → `check-deb-packaging: OK`. Proves `project(mod_authn_totp VERSION 1.0.0
  LANGUAGES C)`, the `TOTP_ENABLE_INTEGRATION_TESTS` option default ON (both
  `unit` and `integration` registered), and configure `-DTOTP_ENABLE_INTEGRATION_TESTS=OFF`
  (the exact flag `debian/rules` passes) builds the DSO + unit suite and runs
  the registered (unit-only) `ctest` — 1/1 Passed, no live httpd.
- **AC-auto-3 (`.deb` artifact + contents)**: **proven** — Docker harness run
  (`docker compose -f test/docker-deb/docker-compose.yml build` + `run --rm
  deb-build`) → `verify-deb: OK`. The built `.deb` carries the DSO at
  `usr/lib/apache2/modules/mod_authn_totp.so`, `authn_totp.load` in
  `mods-available/`, `README.md.gz` under `/usr/share/doc/`, and the
  fresh-install-only postinst/prerm wiring. Two harness fixes landed during
  the proof: `dh-sequence-apache2` added to the image (dpkg-checkbuilddeps
  unmet-dep abort) and `debian/libapache2-mod-authn-totp.install` added
  (load file was not being placed; mod-tile 0.6.1-2 ships both the `.apache2`
  line and a `.install` file — mirrored).
- **Gate**: `gates: test ✓` (verify runs the full CMake build + unit suite).
- **Review**: `review: 4 findings resolved` — 1 bug (`.dockerignore` now
  excludes stale debian/CMake build residue that would poison the harness
  `COPY .`) + 3 lean. Two lean deliberately kept: (a) hand-rolled
  fresh-install-only `apache2_invoke enmod/dismod` guard in postinst/prerm is
  the Contract's spec'd option A (mod-tile-style), kept as the single source
  of truth rather than relying on dh_apache2's default enable; (b) the Docker
  harness being the sole `.deb` proof is per-Contract — the host-side
  `dpkg-buildpackage` is the matching `[human]` check. Lean #3 fixed in-repo:
  `scripts/check-deb-packaging.sh` is documented in AGENTS.md under the
  "Debian packaging — CMake gate proof" heading (repo's `check-A-standalone.sh`
  convention; no CI exists in this repo to wire it further).
- **Provides drift corrections**: `Provides:` matched as-built — the CMake
  `project()` line landed as `LANGUAGES C` (required by CMake's
  VERSION-with-languages syntax), and `debian/rules` carries no
  `override_dh_auto_test` (deliberate: the default ctest gate is the strict one).
- Commit: `28a5a5f` (branch `feature/deb-packaging`).
