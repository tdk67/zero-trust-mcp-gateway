"""Deterministic full-descriptor JCS SHA-256 tool-pin generator for config.json (T-10a)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.shared.config import DEFAULT_CONFIG_PATH, load_config  # noqa: E402
from src.shared.jcs import compute_tool_pin_digest  # noqa: E402
from src.shared.mcp_session import mcp_tool_to_descriptor  # noqa: E402
from src.tickets_mcp_server.tools import TicketToolRegistry  # noqa: E402


def compute_authoritative_tool_pins(config_path: Path | None = None) -> dict[str, str]:
    """Compute sorted `<server_id>.<tool_name>: <sha256>` pins from tool registries."""
    cfg_test = load_config(config_path=config_path, profile="test")
    cids = cfg_test.oidc.client_ids
    pins: dict[str, str] = {}
    for server_id in sorted(cfg_test.active_servers().keys()):
        mode = "mutable" if server_id == cids.tickets_mcp_mutable else "standard"
        registry = TicketToolRegistry(cfg_test, mode=mode)
        for tool in registry.list_tools():
            desc = mcp_tool_to_descriptor(server_id, tool)
            pins[f"{server_id}.{desc.name}"] = compute_tool_pin_digest(desc)
    return dict(sorted(pins.items()))


def check_tool_pins(config_path: Path | None = None) -> list[str]:
    """Compare config.json `mcp_gateway.tool_pins` against authoritative computed pins."""
    path = config_path or DEFAULT_CONFIG_PATH
    cfg = load_config(config_path=path, profile="test")
    expected = compute_authoritative_tool_pins(path)
    actual = dict(sorted(cfg.mcp_gateway.tool_pins.items()))
    diffs: list[str] = []
    for key in sorted(set(expected) | set(actual)):
        if expected.get(key) != actual.get(key):
            diffs.append(
                f"{key}: expected={expected.get(key)!r} actual={actual.get(key)!r}"
            )
    return diffs


def update_config_tool_pins(config_path: Path | None = None) -> dict[str, str]:
    """Write computed tool_pins deterministically into config.json and re-validate."""
    path = config_path or DEFAULT_CONFIG_PATH
    expected = compute_authoritative_tool_pins(path)
    raw_bytes = path.read_bytes()
    newline = "\r\n" if b"\r\n" in raw_bytes else "\n"
    raw = json.loads(raw_bytes.decode("utf-8"))
    raw["mcp_gateway"]["tool_pins"] = expected
    serialized = json.dumps(raw, indent=2) + "\n"
    if newline == "\r\n":
        serialized = serialized.replace("\n", "\r\n")
    path.write_bytes(serialized.encode("utf-8"))
    load_config(config_path=path)
    return expected


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify config.json mcp_gateway.tool_pins matches computed digests without modifying files.",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_CONFIG_PATH,
        help="Optional path to config.json.",
    )
    args = parser.parse_args(argv)

    if args.check:
        diffs = check_tool_pins(args.config)
        if diffs:
            print("Tool pins drift detected:", file=sys.stderr)
            for line in diffs:
                print(f"  - {line}", file=sys.stderr)
            return 1
        pins = compute_authoritative_tool_pins(args.config)
        print(f"Tool pins check passed: {len(pins)} pin(s) up to date.")
        return 0

    pins = update_config_tool_pins(args.config)
    print(f"Updated {len(pins)} tool pin(s) in {args.config}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
