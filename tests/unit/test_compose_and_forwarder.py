"""Unit tests for T-02c: hardened 12-network Compose topology and tester loopback forwarder."""

from __future__ import annotations

import asyncio
import re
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
    cfg = load_config(profile="default")
    base = _load_yaml(ROOT_DIR / "docker-compose.yml")
    test_overlay = _load_yaml(ROOT_DIR / "docker-compose.test.yml")
    conformance_overlay = _load_yaml(ROOT_DIR / "tests" / "integration" / "compose.conformance.yml")

    expected_networks = {
        "edge": False,
        "llm-egress": False,
        "agent": True,
        "mcp": True,
        "api": True,
        "backend": True,
        "data": True,
        "data-tickets": True,
        "data-gateway": True,
        "data-scheduler": True,
        "idp-edge": True,
        "idp-agent": True,
        "idp-scheduler": True,
        "idp-mcp": True,
        "idp-backend": True,
        "smtp": True,
    }
    nets = base["networks"]
    assert len(nets) == 16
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
        "postgres": {"data", "data-tickets", "data-gateway", "data-scheduler"},
        "db-migrate": {"data"},
        "mailpit": {"edge", "smtp"},
        "openbao": {"data", "idp-edge", "idp-agent", "idp-scheduler", "idp-mcp", "idp-backend"},
        "keycloak": {"edge", "data", "idp-edge", "idp-agent", "idp-scheduler", "idp-mcp", "idp-backend", "smtp"},
        "apisix": {"api", "backend", "idp-backend"},
        "tickets-api": {"backend", "data-tickets", "idp-backend"},
        "tickets-mcp-server": {"mcp", "api", "idp-mcp"},
        "tickets-mcp-mutable": {"mcp", "idp-mcp"},
        "mcp-gateway": {"agent", "mcp", "data-gateway", "idp-mcp"},
        "ai-agent": {"agent", "idp-agent", "llm-egress"},
        "agent-scheduler": {"agent", "idp-scheduler", "data-scheduler", "llm-egress"},
        "web-bff": {"edge", "agent", "api", "idp-edge"},
        "tester": {"edge", "agent", "mcp", "api", "backend", "data"},
    }
    for sname, exp_nets in expected_service_nets.items():
        assert set(services[sname]["networks"]) == exp_nets, f"Network mismatch for {sname}"

    # H-1: postgres uses ephemeral tmpfs (no persistent pg_data volume) and profile markers
    volumes = base["volumes"]
    assert "pg_data" not in volumes
    assert any("/var/lib/postgresql/data" in t for t in services["postgres"]["tmpfs"])
    assert services["postgres"]["environment"]["APP_PROFILE"] == "default"
    assert test_overlay["services"]["postgres"]["environment"]["APP_PROFILE"] == "test"

    # L-2: Compose DB bootstrap username and Keycloak bootstrap admin username match config.json
    assert services["postgres"]["environment"]["POSTGRES_USER"] == cfg.services.postgres.bootstrap_user
    assert any(
        f"-U {cfg.services.postgres.bootstrap_user}" in part
        for part in services["postgres"]["healthcheck"]["test"]
    )
    assert services["keycloak"]["environment"]["KC_DB_USERNAME"] == cfg.services.postgres.bootstrap_user
    assert (
        services["keycloak"]["environment"]["KC_BOOTSTRAP_ADMIN_USERNAME"]
        == cfg.services.keycloak.admin_username
    )

    # 7 per-service tmpfs volumes aligned with UID/GID 1000
    tmpfs_vols = {
        "secrets_web_bff": "web-bff",
        "secrets_ai_agent": "ai-agent",
        "secrets_agent_scheduler": "agent-scheduler",
        "secrets_mcp_gateway": "mcp-gateway",
        "secrets_tickets_mcp": "tickets-mcp-server",
        "secrets_tickets_api": "tickets-api",
        "secrets_tester": "tester",
    }
    for vol_name, svc_name in tmpfs_vols.items():
        opts = volumes[vol_name]["driver_opts"]
        assert opts["type"] == "tmpfs"
        assert opts["device"] == "tmpfs"
        assert "uid=1000" in opts["o"]
        assert "gid=1000" in opts["o"]
        if svc_name in services:
            assert services[svc_name]["volumes"] == [f"{vol_name}:/run/openbao-secrets:ro"]

    # M-3 + L-3: env-less secrets-holder builds runtime image once and pins tmpfs mounts (:ro);
    # openbao-init runs as a true one-shot and exits 0.
    holder = services["secrets-holder"]
    assert holder["image"] == "ztmcp-python:local"
    assert holder["build"]["target"] == "runtime"
    assert holder["network_mode"] == "none"
    assert "networks" not in holder
    assert "environment" not in holder
    assert set(holder["volumes"]) == {
        f"{vol_name}:/run/openbao-secrets/{svc_name}:ro"
        for vol_name, svc_name in tmpfs_vols.items()
    }

    init_svc = services["openbao-init"]
    assert init_svc["image"] == "ztmcp-python:local"
    assert "build" not in init_svc
    assert init_svc["restart"] == "no"
    assert "healthcheck" not in init_svc
    assert "--hold-ready-file" not in init_svc["command"]
    assert init_svc["depends_on"]["secrets-holder"]["condition"] == "service_started"
    assert init_svc["depends_on"]["keycloak"]["condition"] == "service_healthy"
    assert init_svc["networks"] == ["idp-edge"]

    migrate_svc = services["db-migrate"]
    assert migrate_svc["image"] == "ztmcp-python:local"
    assert migrate_svc["restart"] == "no"
    assert migrate_svc["depends_on"]["postgres"]["condition"] == "service_healthy"
    assert test_overlay["services"]["db-migrate"]["environment"]["APP_PROFILE"] == "test"

    # tester holds zero bootstrap superuser/root secrets and builds tester target separately
    tester_env = services["tester"]["environment"]
    assert "POSTGRES_PASSWORD" not in tester_env
    assert "OPENBAO_ROOT_TOKEN" not in tester_env
    assert "test" in services["tester"]["profiles"]
    assert "test" in services["tickets-mcp-mutable"]["profiles"]
    assert test_overlay["services"]["tickets-mcp-mutable"]["profiles"] == []
    assert services["tester"]["image"] == "ztmcp-python-tester:local"
    assert services["tester"]["build"]["target"] == "tester"

    runtime_services = (
        "tickets-api",
        "tickets-mcp-server",
        "tickets-mcp-mutable",
        "mcp-gateway",
        "ai-agent",
        "agent-scheduler",
        "web-bff",
    )
    for svc_name in runtime_services:
        assert services[svc_name]["image"] == "ztmcp-python:local"
        assert "build" not in services[svc_name]
        assert services[svc_name]["environment"]["APP_PROFILE"] == "default"
        assert "--factory" in services[svc_name]["command"]
    for svc_name in (*runtime_services, "tester"):
        assert services[svc_name]["depends_on"]["openbao-init"]["condition"] == "service_completed_successfully"

    # Default vs test overlay mounts & profiles + M-4 conformance marker
    assert services["keycloak"]["build"]["dockerfile"] == "infra/docker/Dockerfile.keycloak"
    assert "--optimized" in services["keycloak"]["command"]
    assert any("realm-export.json" in v for v in services["keycloak"]["volumes"])
    assert any("apisix.yaml" in v for v in services["apisix"]["volumes"])
    assert any("realm-export.test.json" in v for v in test_overlay["services"]["keycloak"]["volumes"])
    assert any("apisix.test.yaml" in v for v in test_overlay["services"]["apisix"]["volumes"])
    assert test_overlay["services"]["openbao-init"]["environment"]["APP_PROFILE"] == "test"
    assert conformance_overlay["services"]["tester"]["environment"]["CONFORMANCE_WHOAMI_STUB"] == "1"
    assert (
        conformance_overlay["services"]["tickets-api"]["depends_on"]["openbao-init"]["condition"]
        == "service_completed_successfully"
    )


def test_compose_secret_interpolations_fail_fast() -> None:
    """Verify M-1: every ${VAR} interpolation across Compose files uses :? fail-fast syntax."""
    compose_files = (
        ROOT_DIR / "docker-compose.yml",
        ROOT_DIR / "docker-compose.test.yml",
        ROOT_DIR / "tests" / "integration" / "compose.conformance.yml",
    )
    pattern = re.compile(r"\$\{([^}]+)\}")
    total_interpolations = 0
    for path in compose_files:
        text = path.read_text(encoding="utf-8")
        for match in pattern.finditer(text):
            total_interpolations += 1
            expr = match.group(1)
            assert ":?" in expr, f"Unsafe Compose interpolation without :? in {path.name}: ${{{expr}}}"
            _, err_msg = expr.split(":?", 1)
            assert err_msg.strip(), f"Empty error message in :? interpolation in {path.name}: ${{{expr}}}"
    assert total_interpolations >= 6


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
