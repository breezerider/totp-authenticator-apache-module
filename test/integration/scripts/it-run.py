#!/usr/bin/env python3
"""Privileged-env integration-test executor.

Run this in the privileged env (root or capable user). It opens a Unix domain
socket with group read/write perms so an unprivileged peer in the same group
can drive integration-test commands and capture their output remotely.

Usage (privileged env):
    ./test/integration/scripts/it-run.py [--socket PATH] [--gid N] [--mode MODE] [CMD ...]

  --socket PATH  Unix socket path (default: test/integration/scripts/it-run.sock).
  --gid N        Group ID to own the socket (default: 100).
  --mode MODE    Socket file mode, octal (default: 0660).
  CMD            The single preloaded shell command that `RUN` executes.

Protocol (line-delimited text, one command per line, UTF-8):
  Server greeting on connect:
      READY <command>\n
  Client -> Server:
      RUN            run the preloaded command
      QUIT           close connection
  Server -> Client, for a RUN:
      STATUS <exit_code>\n
      <merged stdout+stderr>\n
      __END__\n

  Any other verb is answered with ERROR unknown verb.

Security: anyone in the owning group can execute the preloaded command via
this socket. The privileged env trusts that group. Bind the socket to a path
only that group can reach (default lives under test/integration/scripts/).

Stdlib only; no external deps.
"""
import argparse
import os
import signal
import socket
import subprocess
import sys

DEFAULT_SOCKET = os.path.join(os.path.dirname(os.path.abspath(__file__)), "it-run.sock")
DEFAULT_GID = 100
DEFAULT_MODE = 0o660


def run_cmd(cmd_line):
    """Run a shell command line, return (exit_code, merged_output_text)."""
    proc = subprocess.run(
        cmd_line,
        shell=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return proc.returncode, proc.stdout


def safe_send(conn, data):
    """Send bytes, swallowing a client that vanished mid-write. A broken pipe
    here must not kill the whole server (it would take down every later
    integration run with it). Warn loudly when a send fails — the client
    disconnected before the output was written out in full, so that result is
    lost and the loss must not go unnoticed."""
    try:
        conn.sendall(data)
    except OSError as e:
        print(f"it-run: WARNING client disconnected before output was fully "
              f"written ({len(data)} bytes pending, {e}); result lost",
              file=sys.stderr, flush=True)


def write_block(conn, exit_code, output):
    payload = f"STATUS {exit_code}\n{output}__END__\n"
    safe_send(conn, payload.encode("utf-8", errors="replace"))


def handle_client(conn, command):
    print("Client connected", flush=True)
    safe_send(conn, f"READY {command}\n".encode())
    buf = b""
    while True:
        try:
            data = conn.recv(4096)
        except ConnectionResetError:
            break
        if not data:
            break
        buf += data
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            req = line.decode("utf-8", errors="replace").strip()
            if not req:
                continue
            parts = req.split(None, 1)
            verb = parts[0].upper()

            if verb == "QUIT":
                print("Quit", flush=True)
                safe_send(conn, b"BYE\n")
                try:
                    conn.close()
                except OSError:
                    pass
                return
            if verb == "RUN":
                print(f"Running {command}... ", end='', flush=True)
                exit_code, output = run_cmd(command)
                print(f"{exit_code}", flush=True)
                write_block(conn, exit_code, output)
            else:
                safe_send(conn, f"ERROR unknown verb {verb!r}\n".encode())
    try:
        conn.close()
    except OSError:
        pass


def make_listener(sock_path, gid, mode):
    """Create a fresh listening Unix socket bound to sock_path, with the
    owning group and mode applied. Returns the listening socket."""
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    os.chmod(sock_path, mode)
    try:
        os.chown(sock_path, -1, gid)
    except PermissionError as e:
        print(f"warn: cannot chown socket to gid {gid}: {e}", file=sys.stderr)
    srv.listen(8)
    return srv


def serve(sock_path, gid, mode, preloaded):
    srv = make_listener(sock_path, gid, mode)
    # Poll accept so we can notice the socket file being removed externally
    # (e.g. `rm test/integration/scripts/it-run.sock`) and recreate it — otherwise the server
    # keeps running but is unreachable.
    srv.settimeout(1.0)
    print(f"it-run: listening on {sock_path} (mode {oct(mode)}, gid {gid}); "
          f"preloaded command: {preloaded}", file=sys.stderr)

    stop = {"flag": False}

    def _stop(signum, frame):
        stop["flag"] = True
        srv.close()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    while not stop["flag"]:
        if not os.path.exists(sock_path):
            # Socket file removed underneath us — recreate the listener so the
            # server stays reachable.
            print(f"it-run: socket file {sock_path} removed; recreating",
                  file=sys.stderr)
            try:
                srv.close()
            except OSError:
                pass
            srv = make_listener(sock_path, gid, mode)
            srv.settimeout(1.0)
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        handle_client(conn, preloaded)

    if os.path.exists(sock_path):
        try:
            os.unlink(sock_path)
        except OSError:
            pass
    print("it-run: stopped", file=sys.stderr)


def main():
    ap = argparse.ArgumentParser(description="Privileged IT executor socket")
    ap.add_argument("--socket", default=DEFAULT_SOCKET, help="Unix socket path")
    ap.add_argument("--gid", type=int, default=DEFAULT_GID, help="Owning group id")
    ap.add_argument("--mode", type=lambda s: int(s, 8), default=DEFAULT_MODE,
                    help="Socket mode, octal (default 0660)")
    ap.add_argument("command", type=str, help="Preloaded shell command")
    args = ap.parse_args()
    serve(args.socket, args.gid, args.mode, args.command)


if __name__ == "__main__":
    main()