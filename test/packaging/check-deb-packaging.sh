#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

# AC-auto-2 (version): project() declares VERSION 1.1.0
grep -q 'project(mod_authn_totp VERSION 1.1.0 LANGUAGES C)' CMakeLists.txt \
  || { echo "FAIL: no project VERSION 1.1.0"; exit 1; }

# AC-auto-1 default ON: both unit and integration registered
rm -rf build && cmake -S . -B build
cmake --build build -j --target mod_authn_totp test_units run_units
ctest --test-dir build -N | grep -q 'Test #[0-9]*: unit' \
  || { echo "FAIL: unit not registered by default"; exit 1; }
ctest --test-dir build -N | grep -q 'Test #[0-9]*: integration' \
  || { echo "FAIL: integration not registered by default (option default should be ON)"; exit 1; }

# AC-auto-2 (build passes) + AC-auto-4 (unit runs, integration skipped):
# fresh configure with the option OFF -> build DSO + units, run the whole
# registered suite (unit only, no live httpd required).
rm -rf build && cmake -S . -B build -DTOTP_ENABLE_INTEGRATION_TESTS=OFF
cmake --build build -j --target mod_authn_totp test_units run_units
ctest --test-dir build -N | grep -q 'Test #[0-9]*: integration' \
  && { echo "FAIL: integration still registered with OFF"; exit 1; }
ctest --test-dir build --output-on-failure

echo "check-deb-packaging: OK"
