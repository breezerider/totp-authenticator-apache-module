#!/usr/bin/env python3
"""Driver for t/scripts/it-run.py — connect to the live socket, RUN the
preloaded command, pipe output to stdout/stderr. Exit with the command's
status code.

Usage:
    ./t/scripts/it-run-driver.py                        # default socket
    ./t/scripts/it-run-driver.py --socket PATH           # explicit socket
    ./t/scripts/it-run-driver.py --print-command         # also echo the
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

RUNNER_DIR = os.path.dirname(__file__)
DEFAULT_SOCKET = f"{RUNNER_DIR}/it-run.sock"
DEFAULT_TIMEOUT = 300  # seconds for the full RUN round-trip


def recv_until(sock, marker, timeout):
    """Read until marker seen or EOF. Returns decoded text."""
    sock.settimeout(timeout)
    buf = b""
    while marker not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf.decode("utf-8", errors="replace")


def main():
    ap = argparse.ArgumentParser(description="Drive it-run.py over its socket")
    ap.add_argument("--socket", default=DEFAULT_SOCKET, help="Unix socket path")
    ap.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT,
                    help="Timeout for the RUN round-trip, seconds")
    ap.add_argument("--print-command", action="store_true",
                    help="Print the preloaded command to stderr before running")
    args = ap.parse_args()

    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(args.socket)
    except (FileNotFoundError, ConnectionRefusedError, PermissionError) as e:
        print(f"it-run-driver: cannot connect to {args.socket}: {e}",
              file=sys.stderr)
        return 127

    # Greeting: READY <cmd>\n
    greeting = recv_until(s, b"\n", 5)
    if not greeting.startswith("READY "):
        print(f"it-run-driver: bad greeting: {greeting!r}", file=sys.stderr)
        s.close()
        return 126
    cmd = greeting[len("READY "):].rstrip("\n")
    if args.print_command:
        print(f"it-run-driver: preloaded command: {cmd}", file=sys.stderr)

    # RUN the preloaded command.
    s.sendall(b"RUN\n")
    block = recv_until(s, b"__END__\n", args.timeout)

    # Parse STATUS <exit>\n then the body up to __END__\n.
    if not block.startswith("STATUS "):
        print(f"it-run-driver: bad block: {block!r}", file=sys.stderr)
        s.close()
        return 126
    first_nl = block.find("\n")
    try:
        exit_code = int(block[len("STATUS "):first_nl])
    except ValueError:
        print(f"it-run-driver: bad STATUS line: {block[:first_nl]!r}",
              file=sys.stderr)
        s.close()
        return 126
    body = block[first_nl + 1:]
    if body.endswith("__END__\n"):
        body = body[:-len("__END__\n")]
    elif body.endswith("__END__"):
        body = body[:-len("__END__")]
    sys.stdout.write(body)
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