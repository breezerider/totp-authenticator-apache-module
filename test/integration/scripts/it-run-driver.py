#!/usr/bin/env python3
"""Driver for test/integration/scripts/it-run.py — connect to the live socket, RUN the
preloaded command, pipe output to stdout/stderr. Exit with the command's
status code.

Usage:
    ./test/integration/scripts/it-run-driver.py                        # default socket
    ./test/integration/scripts/it-run-driver.py --socket PATH           # explicit socket
    ./test/integration/scripts/it-run-driver.py --print-command         # also echo the
                                                        # preloaded command

Protocol (matches it-run.py):
  Server greeting: READY <cmd>\n
  Client: RUN\n          -> Server: STATUS <exit>\n<output>\n__END__\n
  Client: QUIT\n         -> Server: BYE\n

The output is a merged stdout+stderr stream from the preloaded command; this
driver writes it to stdout verbatim and exits with STATUS.
"""
import argparse
import os
import socket
import sys
import time

RUNNER_DIR = os.path.dirname(__file__)
DEFAULT_SOCKET = f"{RUNNER_DIR}/it-run.sock"
DEFAULT_TIMEOUT = 300  # seconds for the full RUN round-trip
GREETING_TIMEOUT = 600  # seconds to wait for the READY greeting


def recv_until(sock, marker, timeout):
    """Read until marker seen, bounded by a total deadline.

    Returns (buf, complete). complete is True iff the marker was seen before
    the deadline. A timeout mid-read, or EOF before the marker (server closed
    early), returns (buf, False) so the caller can signal that the client
    terminated before completion.
    """
    deadline = time.monotonic() + timeout
    buf = b""
    while marker not in buf:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return buf, False
        sock.settimeout(remaining)
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            return buf, False
        if not chunk:
            # EOF before the marker — the server closed the connection early.
            return buf, False
        buf += chunk
    return buf, True


def connect_and_greet(sock_path, timeout):
    """Connect to the socket and read the READY greeting.

    Returns (sock, cmd) on success. On failure prints a message to stderr and
    returns (None, None).
    """
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(sock_path)
    except (FileNotFoundError, ConnectionRefusedError, PermissionError) as e:
        print(f"it-run-driver: cannot connect to {sock_path}: {e}",
              file=sys.stderr)
        return None, None

    greeting, complete = recv_until(s, b"\n", timeout)
    if not complete or not greeting.startswith(b"READY "):
        print(f"it-run-driver: bad greeting: {greeting!r}", file=sys.stderr)
        s.close()
        return None, None
    cmd = greeting[len(b"READY "):].rstrip(b"\n").decode("utf-8", errors="replace")
    return s, cmd


def run_command(sock, timeout):
    """Send RUN, read the STATUS block, and return (exit_code, body).

    On a premature termination (timeout or EOF before __END__) prints a clear
    signal to stderr and returns (None, partial_body).
    """
    sock.sendall(b"RUN\n")
    block, complete = recv_until(sock, b"__END__\n", timeout)

    if not complete:
        print(f"it-run-driver: TERMINATED BEFORE COMPLETION after "
              f"{timeout}s — received {len(block)} bytes, missing "
              f"__END__ marker; output is partial and the exit code is unknown",
              file=sys.stderr)
        return None, block

    if not block.startswith(b"STATUS "):
        print(f"it-run-driver: bad block: {block!r}", file=sys.stderr)
        return None, block
    first_nl = block.find(b"\n")
    try:
        exit_code = int(block[len(b"STATUS "):first_nl])
    except ValueError:
        print(f"it-run-driver: bad STATUS line: {block[:first_nl]!r}",
              file=sys.stderr)
        return None, block
    body = block[first_nl + 1:]
    if body.endswith(b"__END__\n"):
        body = body[:-len(b"__END__\n")]
    elif body.endswith(b"__END__"):
        body = body[:-len(b"__END__")]
    return exit_code, body


def main():
    ap = argparse.ArgumentParser(description="Drive it-run.py over its socket")
    ap.add_argument("--socket", default=DEFAULT_SOCKET, help="Unix socket path")
    ap.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT,
                    help="Timeout for the RUN round-trip, seconds")
    ap.add_argument("--print-command", action="store_true",
                    help="Print the preloaded command to stderr before running")
    args = ap.parse_args()

    s, cmd = connect_and_greet(args.socket, GREETING_TIMEOUT)
    if s is None:
        return 127
    if args.print_command:
        print(f"it-run-driver: preloaded command: {cmd}", file=sys.stderr)

    exit_code, body = run_command(s, args.timeout)
    if exit_code is None:
        # Premature termination — write whatever partial output we got.
        if body:
            sys.stdout.write(body.decode("utf-8", errors="replace"))
            sys.stdout.flush()
        s.close()
        return 124

    sys.stdout.write(body.decode("utf-8", errors="replace"))
    sys.stdout.flush()

    # QUIT.
    s.sendall(b"QUIT\n")
    try:
        s.recv(32)
    except OSError:
        pass
    s.close()
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
