"""Tester container entrypoint starting localhost loopback TCP forwarders from config.json."""

from __future__ import annotations

import asyncio
import contextlib
import subprocess
import sys
import threading
from dataclasses import dataclass
from typing import Sequence
from urllib.parse import urlparse

from src.shared.config import AppConfig, load_config

_CHUNK_BYTES = 65536


@dataclass(frozen=True, slots=True)
class ForwardTarget:
    """Single 127.0.0.1:<local_port> -> <remote_host>:<remote_port> TCP forwarder rule."""

    local_port: int
    remote_host: str
    remote_port: int


def _extract_port(url: str, label: str) -> int:
    parsed = urlparse(url)
    if parsed.port is None:
        raise ValueError(f"Expected explicit port in {label} URL: {url!r}")
    return parsed.port


def build_forward_targets(cfg: AppConfig) -> tuple[ForwardTarget, ...]:
    """Derive tester loopback forwarders dynamically from config.json front-channel URLs."""
    return (
        ForwardTarget(
            local_port=_extract_port(cfg.oidc.front_url, "oidc.front_url"),
            remote_host=cfg.services.keycloak.host,
            remote_port=cfg.services.keycloak.port,
        ),
        ForwardTarget(
            local_port=_extract_port(cfg.oidc.web_app_redirect_uri, "oidc.web_app_redirect_uri"),
            remote_host=cfg.services.web_bff.host,
            remote_port=cfg.services.web_bff.port,
        ),
        ForwardTarget(
            local_port=_extract_port(cfg.testing.mailpit_front_url, "testing.mailpit_front_url"),
            remote_host=cfg.services.mailpit_http.host,
            remote_port=cfg.services.mailpit_http.port,
        ),
    )


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            chunk = await reader.read(_CHUNK_BYTES)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
    except (OSError, asyncio.CancelledError):
        pass
    finally:
        with contextlib.suppress(OSError):
            writer.close()


async def _handle_connection(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    remote_host: str,
    remote_port: int,
) -> None:
    try:
        upstream_reader, upstream_writer = await asyncio.open_connection(remote_host, remote_port)
    except OSError:
        with contextlib.suppress(OSError):
            client_writer.close()
        return

    task_up = asyncio.create_task(_pipe(client_reader, upstream_writer))
    task_down = asyncio.create_task(_pipe(upstream_reader, client_writer))
    try:
        await asyncio.gather(task_up, task_down, return_exceptions=True)
    finally:
        for w in (client_writer, upstream_writer):
            with contextlib.suppress(OSError):
                w.close()


class TcpForwarder:
    """Background-thread asyncio loopback TCP proxy for container integration tests."""

    def __init__(self, targets: Sequence[ForwardTarget], bind_host: str = "127.0.0.1") -> None:
        self._targets = tuple(targets)
        self._bind_host = bind_host
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._startup_error: BaseException | None = None
        self._servers: list[asyncio.Server] = []
        self.bound_ports: dict[tuple[str, int], int] = {}

    def __enter__(self) -> TcpForwarder:
        self._thread = threading.Thread(target=self._run_loop, name="tester-forwarder", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=10.0)
        if not self._ready.is_set():
            raise TimeoutError("Timed out waiting for loopback TCP forwarders to bind")
        if self._startup_error is not None:
            raise self._startup_error
        return self

    def __exit__(self, *_: object) -> None:
        loop = self._loop
        if loop is not None and loop.is_running():
            fut = asyncio.run_coroutine_threadsafe(self._shutdown(), loop)
            with contextlib.suppress(Exception):
                fut.result(timeout=5.0)
        if self._thread is not None:
            self._thread.join(timeout=5.0)

    def _run_loop(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        try:
            loop.run_until_complete(self._start_servers())
        except BaseException as exc:
            self._startup_error = exc
            self._ready.set()
            loop.close()
            return
        self._ready.set()
        try:
            loop.run_forever()
        finally:
            pending = asyncio.all_tasks(loop)
            for task in pending:
                task.cancel()
            if pending:
                loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            loop.close()

    async def _start_servers(self) -> None:
        for target in self._targets:
            host = target.remote_host
            port = target.remote_port
            server = await asyncio.start_server(
                lambda r, w, rh=host, rp=port: _handle_connection(r, w, rh, rp),
                host=self._bind_host,
                port=target.local_port,
            )
            self._servers.append(server)
            if server.sockets:
                actual_port = int(server.sockets[0].getsockname()[1])
                self.bound_ports[(host, port)] = actual_port

    async def _shutdown(self) -> None:
        for server in self._servers:
            server.close()
        for server in self._servers:
            with contextlib.suppress(Exception):
                await server.wait_closed()
        if self._loop is not None:
            self._loop.stop()


def main(argv: Sequence[str] | None = None) -> int:
    cmd = list(sys.argv[1:] if argv is None else argv)
    if not cmd:
        print("Usage: python -m tests.support.tester_entrypoint <command> [args...]", file=sys.stderr)
        return 2
    cfg = load_config()
    targets = build_forward_targets(cfg)
    with TcpForwarder(targets):
        proc = subprocess.run(cmd, check=False)
        return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
