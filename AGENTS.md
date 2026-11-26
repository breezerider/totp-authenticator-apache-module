# AGENTS.md

Compact guidance for OpenCode sessions in this repo. Things that take reading
multiple files to infer and that an agent would likely guess wrong.

## What this is

Apache httpd loadable module implementing TOTP authentication (Google
Authenticator compatible) + optional AND-combined second factor (MFA).
Two source files: `mod_authn_totp.c` (Apache-facing) and `totp_core.c`
(APR-only pure logic). Build with CMake. The
pure core is compiled ONCE as an OBJECT library and linked into both the
module DSO and the unit test binary — single source of truth, no
compile-twice. Do not split `totp_core.c` when adding logic the unit
tests need to cover; put it there and link the new target.

On-disk naming: in `raw` filename mode the per-user basename is the
username verbatim; in `base32` mode it is `b32.<base32-of-username>` —
the `b32.` prefix is a namespace discriminator (run-5 F1) that must never
be dropped, because a bare base32 basename is exactly a valid raw-mode
username. The prefix is a parity contract between C
`totp_user_filename` and Perl `encode_username` (generated script
template) — change both together; goldens live in
`test/unit/test_units.c` (suite `G12_user_filename_mode`) and
`test/packaging/provision.t` §6.

## Build

Out-of-source, into `build/`. `apxs` is query-only
(`-q INCLUDEDIR/LIBEXECDIR`); `apr-1-config` provides APR flags. Find
modules live in `cmake/`.

Debian/Ubuntu deps: `apache2-dev`, `libapr1-dev`, `cmake`, C compiler.

```
rm -rf build && cmake -S . -B build
cmake --build build -j --target mod_authn_totp
```

Produces `build/mod_authn_totp.so` (`PREFIX ""` — unversioned). Install:

```
sudo cmake --build build --target install-module
```

## Tests

Two-tier. Unit (no httpd) + integration (live httpd, env-gated).

### Unit — fast, no Apache required

```
cmake --build build -j --target test_units run_units
ctest --test-dir build -R '^unit$' --output-on-failure
```

`run_units` wraps `test_units` (ABTS suites) and compares actual failures
against a compile-time expected-fail list in `test/unit/run_units.c:21`
(`expected_fail[]`). Exit codes (read `run_units.c` before editing):

- 0 = actual failures ⊆ expected (known reds OK)
- 1 = a suite failed NOT in the expected list (regression)
- 2 = an expected-fail suite PASSED (list is stale, shrink it)

When a fix turns a previously-red suite green, **shrink `expected_fail[]`
in the same change** or exit 2 fails the gate.

### Integration — needs live httpd + installed DSO + Perl

```
ctest --test-dir build -R '^integration$' --output-on-failure
# or directly:
perl test/integration/TEST
```

`test/integration/TEST` (Apache::Test) boots an isolated Apache on port 18080 and runs
`test/integration/*.t`. Prereqs: `Apache::Test` (CPAN `Apache-Test`),
`Digest::HMAC_SHA1`, `httpd` in `PATH`, the DSO installed.

`test/integration/TEST` wipes `test/integration/state/` AND
`test/integration/state-b32/` on every run — consumed codes/logins reset so
prior runs don't poison this one. Don't persist state across runs.

`test/integration/*.t` use plain **Test::More** (not Apache::Test response modules).
Files starting `r0` are repro style: `r03`/`r06`/`r07` are red-TODO
(`Test::More TODO { ... }`, exit 0 even when red); `r09` is a plain
green proof (landed with its fix); `t0*` are green-or-red.

`test/integration/00-cross-check.t` proves the Perl TOTP generator (`test/integration/lib/TOTP.pm`)
agrees with the C core on RFC 6238 KAT vectors. Standalone:
`prove -I test/integration/lib test/integration/00-cross-check.t`.

### Privileged-env IT runner

Integration tests run via the socket: `it-run.py` (server, owned by the
privileged env) serves a Unix socket; `it-run-driver.py` (client, runs in
the agent) connects and `RUN`s the preloaded command. Two hosts, one socket:

- **Privileged env (root or capable user):** start `it-run.py` once and
  leave it running — it serves `test/integration/scripts/it-run.sock`
  (default gid 100, mode 0660). Without a running server, the driver has
  nothing to talk to.
- **Agent context:** invoke integration tests through `it-run-driver.py`
  (e.g. `./test/integration/scripts/it-run-driver.py`), not `perl
  test/integration/TEST` or `ctest -R ^integration$` directly — those need
  httpd + root-owned `stateDir` and don't work here.

Used for tests that need root-owned `stateDir` or `httpd.conf` perms.
Stdlib Python only. The privilege split is the whole point: unprivileged
agents drive; the privileged env owns the socket and the resource.

**Always capture driver output to a file** — a full IT run takes
~30s+ and emits 300+ KB of Apache::Test/Harness/Server output
(startup warnings, per-test stdout/stderr, error_log excerpt,
httpd dumps). Don't echo it back into the agent conversation.
Redirect once, re-read with `grep`/`tail` as needed:

```
./test/integration/scripts/it-run-driver.py \
    > test/integration/logs/last-driver.log 2>&1
echo "exit=$?"
# then parse:
grep -E "Result:|Failed [0-9]+/[0-9]+ subtests|^integration/[a-z0-9]+\.t " \
    test/integration/logs/last-driver.log
grep -A2 "Failed tests:" test/integration/logs/last-driver.log
```

`test/integration/logs/` is also where Apache::Test writes its own
`error_log` / `access_log` / `httpd.pid` — use those for per-test
debugging (the driver log only carries the merged stdout/stderr of the
preloaded command, not httpd's own log stream).

Reruns are cheap — the socket keeps state, but `test/integration/TEST`
wipes `test/integration/state/` on every invocation, so prior runs
don't poison the next one. Skip the cache only when explicitly asked,
or when the run is sub-second (it isn't — httpd startup alone is ~5s).

### Driver script tests — provision-totp-user

`test/packaging/provision.t` (plain Test::More, driven with `prove`; also
registered as the CTest `provision-totp-user`, gated by
`TOTP_ENABLE_PACKAGING_TESTS`) is the
behavioural harness for the GENERATED provisioning script. Every assertion
configures the project into a throwaway build dir (`-DTOTP_ENABLE_INTEGRATION_TESTS=OFF`)
and runs `build/provision-totp-user` against File::Temp dirs — no httpd, no
root. Includes the run-5 F2 live-attack repros (planted tmp-symlink farm,
dangling `.bak`, hostile users dirs) and statistical generators (χ² probes).
Run it directly: `prove test/packaging/provision.t`.

### Debian packaging — CMake gate proof

The `debian/` tree is gated by `test/packaging/check-deb-packaging.sh` (run from the
repo root). It proves the CMake-side package criteria: `project()` declares
`VERSION 1.2.1`, the `TOTP_ENABLE_INTEGRATION_TESTS` and
`TOTP_ENABLE_PACKAGING_TESTS` options default ON and gate the `integration`
/ `readme-doc-grep` / `provision-totp-user` CTest registrations, and a
configure passing exactly what `debian/rules` passes
(`-DTOTP_ENABLE_INTEGRATION_TESTS=OFF -DTOTP_ENABLE_PACKAGING_TESTS=OFF`)
builds the DSO + unit suite and runs the registered (unit-only)
tests with no live httpd required. The `.deb`-artifact proof lives in the
Docker test harness (`test/packaging/`, see `docs/ristretto/manual-checks.md`
§deb-packaging); the committed `debian/` files must stay valid for a plain
host-side `dpkg-buildpackage -b -us -uc`.

**Gotcha:** the gate does `rm -rf build` TWICE and leaves `build/` in the
options-OFF state (integration/packaging ctest registrations
gone, registration is option-dependent). After running it, reconfigure for
IT work: `rm -rf build && cmake -S . -B build`. A full gate run also needs
several minutes (reconfigures + builds + 180+ probe-driven tests).

## Fixture conventions

Fixture users live in `test/integration/conf/<username>` (per-user token files). The
shared secret is RFC 6238 reference key
`GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ` (base32 of ASCII
`"12345678901234567890"`), matched in `test/integration/lib/TOTP.pm`. The per-user
files keyed by this secret: `testuser`, `t10userreuse`, `r03usernoreuse`
(most other `conf/` fixtures use it too).

`test/integration/scripts/generate_totp.pl` prints the LIVE TOTP for a DIFFERENT
hardcoded secret (`TVANQ4XMI2TH4ISBFJXZMD67BU`) — test-only, the Docker
sample uses it; do not use it to seed a real account.

`test/packaging/totp/users/testuser` carries a publicly-known secret; that
is intentional for the sample. Do not "fix" by rotating — it's the
documented test vector.

`test/integration/conf/extra.conf.in` Directory blocks SHARE `test/integration/state/`. A code burnt
for a user in `<Directory /protected/>` is burnt for the same user in
`/protected/reuseoff/` too. Use dedicated usernames when isolation
matters (pattern: `r05scratchreuse`, `t20alignusr`, `r04totpfresh`).

Filename-mode is configtest-isolated: sections with DIFFERENT
`TOTPAuthUserFilenameMode` must not share a `TOTPAuthTokenDir`/`StateDir`
(the module errors at parse time — `t24filename-namespace.t` proves both
directive orders). The base32 fixture therefore lives in dedicated dirs:
token files in `test/integration/conf-b32/` (example pinned user:
`t23email@example.org` → file `b32.OQZDGZLNMFUWYQDFPBQW24DMMUXG64TH`),
state in `test/integration/state-b32/` (wiped by `TEST` like `state/`).

`test/integration/state/` and `state-b32/` are wiped by `test/integration/TEST`
but `test/integration/conf/` + `conf-b32/` fixtures persist. Adding
a new fixture user requires editing `test/integration/conf/extra.conf.in` AND creating
a matching token file in `test/integration/conf/` (or `conf-b32/` with the
`b32.` basename).

## Source structure

- `mod_authn_totp.c` — Apache-facing: hooks, config, directives,
  filters, authn providers, state-file wrappers, session (socache).
- `totp_core.c` — pure APR: TOTP/HMAC generation, token hashing,
  callback policy (`cb_check_code` / `cb_rate_limit`
  / `cb_scratch_consumed`), file helper read-modify-rename, form
  helpers, sid generation, AND-walk, install gate predicate, the
  load-time stateDir sweep, and TWO parse-time registries on `pconf`:
  the sweep registry (stateDir paths only) and the run-5 F1 mode-conflict
  registry (`TOTP_MODE_REGISTRY_KEY` — tokenDir+stateDir paths, per-dir
  owner, filename mode; two different-owner sections with diverging modes
  on one path = configtest error; the check is final-state pairwise so
  directive order inside a block doesn't matter).
  Unit-tested via `test/unit/test_units.c` (ABTS). Anything touching `apr_*`
  but not Apache request config goes here.
- `totp_core.h` — public API + shared types.
- `test/unit/stubs.c` — stubs used by the unit harness (no Apache).

## Conventions that differ from defaults

- Tests are the gate for everything: never land a feat/fix without a
  unit and/or integration test that flips the corresponding red-TODO to
  green or proves the new behavior green.
- `docs/ristretto/` (per-project, from the
  [ristretto](https://github.com/dietrichgebert/ristretto) planning tool)
  and `.ristretto.json` hold planning state — plans, acceptance
  criteria, manual-checks, roadmap. `docs/ristretto/plans/archived/`
  holds shipped plans; consult them as the primary reference for what
  an existing fix was meant to do and how it was proven.

## When modifying the module

Pure logic goes in `totp_core.c`; Apache-coupled wrappers go in
`mod_authn_totp.c` via injected lock functions (`totp_lock_fn`,
`totp_unlock_fn`) and independent logging (`totp_log_fn`). New
state-file logic should follow this seam so the unit harness reaches
it without an Apache build.

`apply_defaults` (`totp_core.c`) owns server-wins-when-set for
`disallow_reuse` and `rate_limit`; do not bypass it when adding new
per-user config knobs.

Directives follow the `TOTPAuth*` prefix. Time values in
seconds. Context masks: the five storage-topology / security-posture
directives (`TOTPAuthTokenDir`, `TOTPAuthStateDir`,
`TOTPAuthDisallowReuseDefault`, `TOTPAuthRateLimitDefault`,
`TOTPAuthUserFilenameMode`) are ACCESS_CONF — never `.htaccess`, legal
only in conf-only `<Directory>`/`<Location>` blocks (r09 proves the
downgrade); the remaining directives are `OR_AUTHCFG`;
`TOTPAuthSessionCache` is RSRC_CONF (server level).
`set_totp_auth_form_size` is the template for a rich directive
handler (digit + non-zero validation, configtest-visible error string).

Provisioning script (`cmake/provision-totp-user.pl.in`, generated): never
resolve or write file paths that a symlink could steer — tmp files are
`sysopen O_CREAT|O_EXCL` under a urandom suffix, token/`.bak`/QR paths
refuse `-l`, pre-existing dirs are validated (no world/group write, correct
owner, no symlink). Secrets go via `--secret-env`/`--secret-file` or stdin
(`htpasswd -i`), not argv; helpers (`htpasswd`, `qrencode`) go through
`safe_helper_path` before any `system()` from a root run. Keep these
patterns when extending — the attack repros in `provision.t` §20–22 fail
loud if they regress.