"""Unit tests for T-02c: hardened 12-network Compose topology and tester loopback forwarder."""

from __future__ import annotations

import asyncio
import socket
import threading
from pathlib import Path
from typing import Any

import pytest
import yaml

from src.shared.config import ROOT_DIR, load_config
from tests.support.tester_entrypoint import ForwardTarget, TcpForwarder, build_forward_targets


class _ComposeYamlLoader(yaml.SafeLoader):
    pass


def _passthrough_tag(loader: yaml.SafeLoader, node: yaml.Node) -> Any:
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node)
    return loader.construct_scalar(node)


_ComposeYamlLoader.add_constructor("!override", _passthrough_tag)
_ComposeYamlLoader.add_constructor("!reset", _passthrough_tag)


def _load_yaml(path: Path) -> dict[str, Any]:
    return yaml.load(path.read_text(encoding="utf-8"), Loader=_ComposeYamlLoader)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_compose_12_networks_ports_tmpfs_and_ordering() -> None:
    base = _load_yaml(ROOT_DIR / "docker-compose.yml")
    test_overlay = _load_yaml(ROOT_DIR / "docker-compose.test.yml")

    expected_networks = {
        "edge": False,
        "llm-egress": False,
        "agent": True,
        "mcp": True,
        "api": True,
        "backend": True,
        "data": True,
        "idp-edge": True,
        "idp-agent": True,
        "idp-mcp": True,
        "idp-backend": True,
        "smtp": True,
    }
    nets = base["networks"]
    assert set(nets.keys()) == set(expected_networks.keys())
    for net_name, is_internal in expected_networks.items():
        assert nets[net_name]["internal"] is is_internal

    services = base["services"]

    # Only 3 browser-facing host ports published on 127.0.0.1
    published_ports: dict[str, list[str]] = {
        sname: sdef["ports"] for sname, sdef in services.items() if "ports" in sdef
    }
    assert published_ports == {
        "web-bff": ["127.0.0.1:3000:8005"],
        "keycloak": ["127.0.0.1:8080:8080"],
        "mailpit": ["127.0.0.1:8025:8025"],
    }

    # Exact network memberships per DESIGN §2.3
    expected_service_nets = {
        "postgres": {"data"},
        "mailpit": {"edge", "smtp"},
        "openbao": {"data", "idp-edge", "idp-agent", "idp-mcp", "idp-backend"},
        "keycloak": {"edge", "data", "idp-edge", "idp-agent", "idp-mcp", "idp-backend", "smtp"},
        "apisix": {"api", "backend", "idp-backend"},
        "tickets-api": {"backend", "data", "idp-backend"},
        "tickets-mcp-server": {"mcp", "api", "idp-mcp"},
        "tickets-mcp-mutable": {"mcp", "idp-mcp"},
        "mcp-gateway": {"agent", "mcp", "data", "idp-mcp"},
        "ai-agent": {"agent", "idp-agent", "llm-egress"},
        "web-bff": {"edge", "agent", "api", "idp-edge"},
        "tester": {"edge", "agent", "mcp", "api", "backend", "data"},
    }
    for sname, exp_nets in expected_service_nets.items():
        assert set(services[sname]["networks"]) == exp_nets, f"Network mismatch for {sname}"

    # 6 per-service tmpfs volumes aligned with UID/GID 1000
    tmpfs_vols = {
        "secrets_web_bff": "web-bff",
        "secrets_ai_agent": "ai-agent",
        "secrets_mcp_gateway": "mcp-gateway",
        "secrets_tickets_mcp": "tickets-mcp-server",
        "secrets_tickets_api": "tickets-api",
        "secrets_tester": "tester",
    }
    volumes = base["volumes"]
    for vol_name, svc_name in tmpfs_vols.items():
        opts = volumes[vol_name]["driver_opts"]
        assert opts["type"] == "tmpfs"
        assert opts["device"] == "tmpfs"
        assert "uid=1000" in opts["o"]
        assert "gid=1000" in opts["o"]
        assert services[svc_name]["volumes"] == [f"{vol_name}:/run/openbao-secrets:ro"]

    # tester holds zero bootstrap superuser/root secrets
    tester_env = services["tester"]["environment"]
    assert "POSTGRES_PASSWORD" not in tester_env
    assert "OPENBAO_ROOT_TOKEN" not in tester_env
    assert "test" in services["tester"]["profiles"]
    assert "test" in services["tickets-mcp-mutable"]["profiles"]

    # Startup ordering: openbao-init after keycloak healthy; holds tmpfs mounts via ready healthcheck
    assert "--hold-ready-file" in services["openbao-init"]["command"]
    assert "healthcheck" in services["openbao-init"]
    assert services["openbao-init"]["depends_on"]["keycloak"]["condition"] == "service_healthy"
    for svc_name in ("tickets-api", "tickets-mcp-server", "mcp-gateway", "ai-agent", "web-bff", "tester"):
        assert services[svc_name]["depends_on"]["openbao-init"]["condition"] == "service_healthy"
    for svc_name in ("tickets-api", "tickets-mcp-server", "mcp-gateway", "ai-agent", "web-bff"):
        assert services[svc_name]["environment"]["APP_PROFILE"] == "default"

    # Default vs test overlay mounts & profiles
    assert services["keycloak"]["build"]["dockerfile"] == "infra/docker/Dockerfile.keycloak"
    assert "--optimized" in services["keycloak"]["command"]
    assert any("realm-export.json" in v for v in services["keycloak"]["volumes"])
    assert any("apisix.yaml" in v for v in services["apisix"]["volumes"])
    assert any("realm-export.test.json" in v for v in test_overlay["services"]["keycloak"]["volumes"])
    assert any("apisix.test.yaml" in v for v in test_overlay["services"]["apisix"]["volumes"])
    assert test_overlay["services"]["openbao-init"]["environment"]["APP_PROFILE"] == "test"


def test_build_forward_targets_and_live_tcp_forwarder() -> None:
    cfg = load_config(profile="test")
    targets = build_forward_targets(cfg)
    assert targets == (
        ForwardTarget(local_port=8080, remote_host="keycloak", remote_port=8080),
        ForwardTarget(local_port=3000, remote_host="web-bff", remote_port=8005),
        ForwardTarget(local_port=8025, remote_host="mailpit", remote_port=8025),
    )

    bad_cfg = cfg.model_copy(
        update={"oidc": cfg.oidc.model_copy(update={"front_url": "http://localhost"})}
    )
    with pytest.raises(ValueError, match="explicit port"):
        build_forward_targets(bad_cfg)

    # Live loopback TCP echo forwarding test on ephemeral ports
    echo_port = _free_port()
    proxy_port = _free_port()
    ready = threading.Event()
    stop_holder: list[tuple[asyncio.AbstractEventLoop, asyncio.Server]] = []

    def _run_echo() -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        async def _echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            data = await reader.read(1024)
            writer.write(b"ECHO:" + data)
            await writer.drain()
            writer.close()

        async def _boot() -> None:
            srv = await asyncio.start_server(_echo, host="127.0.0.1", port=echo_port)
            stop_holder.append((loop, srv))
            ready.set()
            async with srv:
                await srv.serve_forever()

        try:
            loop.run_until_complete(_boot())
        except asyncio.CancelledError:
            pass
        finally:
            loop.close()

    t = threading.Thread(target=_run_echo, daemon=True)
    t.start()
    assert ready.wait(timeout=5.0)

    try:
        with TcpForwarder([ForwardTarget(proxy_port, "127.0.0.1", echo_port)]):
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=2.0) as sock:
                sock.sendall(b"ping-t02c")
                reply = sock.recv(1024)
            assert reply == b"ECHO:ping-t02c"
    finally:
        echo_loop, echo_srv = stop_holder[0]
        echo_loop.call_soon_threadsafe(echo_srv.close)
        for task in asyncio.all_tasks(echo_loop):
            echo_loop.call_soon_threadsafe(task.cancel)
        t.join(timeout=3.0)
