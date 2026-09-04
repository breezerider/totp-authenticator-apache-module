#!/usr/bin/env bash
# Self-check for test/integration/scripts/it-run.py — starts the server with a single
# preloaded command, drives it via a Python Unix-socket client, asserts the
# round-trip protocol. Exits 0 on pass.
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PY="${PYTHON3:-python3}"
SOCK="$(mktemp -u "${TMPDIR:-/tmp}/itrun-selftest.XXXXXX.sock")"
GID="$(id -g)"

# Phase 1: succeeding command. Phase 2: failing command. Each phase starts
# its own server with one preloaded command.
pass=0
fail=0

run_phase() {
    local cmd="$1"      # preloaded shell command
    local want_exit="$2"  # expected STATUS code
    local want_out="$3"   # expected substring in output

    "$PY" "$SCRIPT_DIR/it-run.py" --socket "$SOCK" --gid "$GID" --mode 0660 "$cmd" &
    local SRV_PID=$!

    # Wait for the socket to appear (≤ 2s).
    local _
    for _ in $(seq 1 40); do
        [ -S "$SOCK" ] && break
        sleep 0.05
    done
    if [ ! -S "$SOCK" ]; then
        echo "FAIL: server socket did not appear at $SOCK" >&2
        fail=$((fail+1))
        kill "$SRV_PID" 2>/dev/null || true
        return
    fi

    "$PY" - "$SOCK" "$cmd" "$want_exit" "$want_out" <<'DRIVER'
import socket, sys
sock_path, cmd, want_exit, want_out = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sock_path)

def recv_until_end(s):
    buf = b""
    while b"__END__\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf.decode("utf-8", errors="replace")

# Greeting echoes the preloaded command.
greeting = s.recv(4096).decode("utf-8", errors="replace")
assert greeting == f"READY {cmd}\n", f"greeting was {greeting!r}"

# RUN (no arg) runs the single preloaded command.
s.sendall(b"RUN\n")
block = recv_until_end(s)
assert f"STATUS {want_exit}" in block, block
assert want_out in block, block

# QUIT closes the connection.
s.sendall(b"QUIT\n")
bye = s.recv(32).decode()
assert bye.startswith("BYE"), bye
s.close()
print("PASS")
DRIVER
    local rc=$?
    if [ $rc -eq 0 ]; then pass=$((pass+1)); else fail=$((fail+1)); fi
    # Ensure server is down before the next phase reuses the socket path.
    kill "$SRV_PID" 2>/dev/null || true
    wait "$SRV_PID" 2>/dev/null || true
    rm -f "$SOCK"
}

trap 'rm -f "$SOCK"' EXIT

run_phase "echo hello-from-server" 0 "hello-from-server"
run_phase "exit 7"                 7 ""

echo "self-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]