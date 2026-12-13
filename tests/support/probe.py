"""Container TCP reachability probe CLI for AT-2.5 network segmentation tests."""

from __future__ import annotations

import argparse
import socket
import sys


def check_tcp_reachable(host: str, port: int, timeout: float = 2.0) -> tuple[bool, str]:
    """Attempt one TCP connect to `(host, port)` and return `(reachable, detail)`."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, f"REACHABLE {host}:{port}"
    except OSError as exc:
        return False, f"UNREACHABLE {host}:{port}: {exc}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", help="Target hostname or IP address.")
    parser.add_argument("port", type=int, help="Target TCP port.")
    parser.add_argument("--timeout", type=float, default=2.0, help="Connect timeout in seconds.")
    args = parser.parse_args(argv)

    ok, detail = check_tcp_reachable(args.host, args.port, timeout=args.timeout)
    if ok:
        print(detail)
        return 0
    print(detail, file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
