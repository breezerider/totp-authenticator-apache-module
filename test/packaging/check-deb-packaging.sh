#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

# AC-auto-2 (version): project() declares VERSION 1.2.1
grep -q 'project(mod_authn_totp VERSION 1.2.1 LANGUAGES C)' CMakeLists.txt \
  || { echo "FAIL: no project VERSION 1.2.1"; exit 1; }

# AC-auto-1 default ON: unit, integration and the two packaging harness tests
# are all registered
rm -rf build && cmake -S . -B build
cmake --build build -j --target mod_authn_totp test_units run_units
ctest --test-dir build -N | grep -q 'Test #[0-9]*: unit' \
  || { echo "FAIL: unit not registered by default"; exit 1; }
ctest --test-dir build -N | grep -q 'Test #[0-9]*: integration' \
  || { echo "FAIL: integration not registered by default (option default should be ON)"; exit 1; }
ctest --test-dir build -N | grep -q 'Test #[0-9]*: readme-doc-grep' \
  || { echo "FAIL: readme-doc-grep not registered by default"; exit 1; }
ctest --test-dir build -N | grep -q 'Test #[0-9]*: provision-totp-user' \
  || { echo "FAIL: provision-totp-user not registered by default"; exit 1; }

# AC-auto-2 (build passes) + AC-auto-4 (unit runs, rest skipped): fresh
# configure passing exactly what debian/rules passes -> build DSO + units,
# run the whole registered suite (unit only, no live httpd, no packaging
# scripts required).
rm -rf build && cmake -S . -B build -DTOTP_ENABLE_INTEGRATION_TESTS=OFF -DTOTP_ENABLE_PACKAGING_TESTS=OFF
cmake --build build -j --target mod_authn_totp test_units run_units
ctest --test-dir build -N | grep -q 'Test #[0-9]*: integration' \
  && { echo "FAIL: integration still registered with OFF"; exit 1; }
ctest --test-dir build -N | grep -q 'Test #[0-9]*: readme-doc-grep' \
  && { echo "FAIL: readme-doc-grep still registered with OFF"; exit 1; }
ctest --test-dir build -N | grep -q 'Test #[0-9]*: provision-totp-user' \
  && { echo "FAIL: provision-totp-user still registered with OFF"; exit 1; }
ctest --test-dir build --output-on-failure

# user-provision-script (AC auto, host-side): the generated script exists in
# the build tree with the injected Debian defaults and is real Perl.
test -x build/provision-totp-user || { echo "FAIL: no executable build/provision-totp-user"; exit 1; }
grep -q "use constant DISTRO_FAMILY_CFG" build/provision-totp-user \
  || { echo "FAIL: no injected DISTRO_FAMILY_CFG"; exit 1; }
# the default configure above pins nothing, so auto-detect ran; the packaged
# build pins `debian` via debian/rules. Both must yield a known family.
grep -qE "DISTRO_FAMILY_CFG[[:space:]]*=>[[:space:]]*'(debian|rhel|suse|fallback)'" build/provision-totp-user \
  || { echo "FAIL: DISTRO_FAMILY_CFG is not a known family"; exit 1; }
grep -qE "FILENAME_MODE_CFG[[:space:]]*=>[[:space:]]*'(raw|base32)'" build/provision-totp-user \
  || { echo "FAIL: FILENAME_MODE_CFG is not raw|base32"; exit 1; }
perl -c build/provision-totp-user >/dev/null 2>&1 \
  || { echo "FAIL: generated script does not pass perl -c"; exit 1; }

# the script's own behaviour suite (U5) — the tool the package ships
perl test/packaging/provision.t \
  || { echo "FAIL: test/packaging/provision.t"; exit 1; }

echo "check-deb-packaging: OK"
