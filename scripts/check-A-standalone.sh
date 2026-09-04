#!/usr/bin/env bash
# Feature A standalone gate: build static_A_totp_smoke.c against totp_core.c
# with apr-1 only (no httpd, no apxs). Criterion 2.
set -euo pipefail

# compile-dependent file paths resolved from script location
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CFLAGS="$(apr-1-config --cflags)"
# apr_sha1_* (used by hmac_sha1) lives in libaprutil-1; still APR-only.
APRLIB="$(apr-1-config --link-ld) -L/usr/lib64 -laprutil-1"
INC="-I$ROOT -I$(apr-1-config --includedir 2>/dev/null)"

obj="$ROOT/build/totp_core.o"
smoke="$ROOT/build/static_A_totp_smoke"

mkdir -p "$ROOT/build"
rm -f "$obj" "$smoke"

gcc $CFLAGS $INC -c "$ROOT/totp_core.c" -o "$obj"
gcc $CFLAGS $INC -c "$ROOT/test/unit/static_A_totp_smoke.c" -o "$ROOT/build/smoke.o"
gcc $CFLAGS -o "$smoke" "$ROOT/build/smoke.o" "$obj" $APRLIB
"$smoke"
echo "check-A-standalone: OK"
