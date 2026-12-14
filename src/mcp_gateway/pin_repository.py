"""Gateway persistence repositories for authoritative tool pins & server allowlist."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence

import asyncpg

from src.shared.config import AppConfig
from src.shared.db_pool import HotSwappableAsyncpgPool
from src.shared.schemas import ToolPinRecord, ToolPinStatus


def build_authoritative_tool_pins(cfg: AppConfig) -> list[ToolPinRecord]:
    """Parse `cfg.mcp_gateway.tool_pins` into ToolPinRecord baselines for active servers."""
    active_servers = set(cfg.active_servers().keys())
    blocked_tools = set(cfg.mcp_gateway.privilege_ceiling_blocked_tools)
    pins: list[ToolPinRecord] = []
    for full_name, digest in sorted(cfg.mcp_gateway.tool_pins.items()):
        if "." not in full_name:
            raise ValueError(f"Invalid tool_pins key {full_name!r}: expected '<server_id>.<tool_name>'")
        server_id, tool_name = full_name.split(".", 1)
        if not server_id or not tool_name:
            raise ValueError(f"Invalid tool_pins key {full_name!r}: empty server_id or tool_name")
        if server_id not in active_servers:
            continue
        if not cfg.lab_mode and tool_name in blocked_tools:
            continue
        pins.append(
            ToolPinRecord(
                server_id=server_id,
                tool_name=tool_name,
                sha256_digest=digest,
                status=ToolPinStatus.PINNED,
            )
        )
    return pins


async def sync_mcp_servers(pool: HotSwappableAsyncpgPool, cfg: AppConfig) -> None:
    """Atomically synchronize `gateway.mcp_servers` table from `cfg.active_servers()`."""
    servers = cfg.active_servers()

    async def _tx(conn: asyncpg.Connection) -> None:
        await conn.execute("LOCK TABLE mcp_servers IN SHARE ROW EXCLUSIVE MODE")
        for server_id, scfg in sorted(servers.items()):
            await conn.execute(
                "INSERT INTO mcp_servers (server_id, base_url, allowlisted, lab_only) "
                "VALUES ($1, $2, $3, $4) "
                "ON CONFLICT (server_id) DO UPDATE "
                "SET base_url = EXCLUDED.base_url, "
                "allowlisted = EXCLUDED.allowlisted, "
                "lab_only = EXCLUDED.lab_only",
                server_id,
                scfg.base_url,
                scfg.allowlisted,
                scfg.lab_only,
            )
        if servers:
            await conn.execute(
                "DELETE FROM mcp_servers WHERE NOT (server_id = ANY($1::text[]))",
                sorted(servers.keys()),
            )
        else:
            await conn.execute("DELETE FROM mcp_servers")

    await pool.run_in_transaction(_tx, idempotent=True)


class PostgresToolPinRepository:
    """Async PostgreSQL implementation of ToolPinRepositoryPort."""

    def __init__(self, *, pool: HotSwappableAsyncpgPool) -> None:
        self._pool = pool

    async def get_pin(self, server_id: str, tool_name: str) -> ToolPinRecord | None:
        row = await self._pool.fetchrow(
            "SELECT server_id, tool_name, sha256_digest, status "
            "FROM tool_pins WHERE server_id = $1 AND tool_name = $2",
            server_id,
            tool_name,
        )
        if row is None:
            return None
        return ToolPinRecord(
            server_id=str(row["server_id"]),
            tool_name=str(row["tool_name"]),
            sha256_digest=str(row["sha256_digest"]),
            status=ToolPinStatus(str(row["status"])),
        )

    async def upsert_pin(self, pin: ToolPinRecord) -> None:
        await self._pool.execute(
            "INSERT INTO tool_pins (server_id, tool_name, sha256_digest, status) "
            "VALUES ($1, $2, $3, $4) "
            "ON CONFLICT (server_id, tool_name) DO UPDATE "
            "SET sha256_digest = EXCLUDED.sha256_digest, status = EXCLUDED.status",
            pin.server_id,
            pin.tool_name,
            pin.sha256_digest,
            pin.status.value,
            idempotent=True,
        )

    async def set_status(
        self, server_id: str, tool_name: str, status: ToolPinStatus
    ) -> None:
        await self._pool.execute(
            "UPDATE tool_pins SET status = $3 WHERE server_id = $1 AND tool_name = $2",
            server_id,
            tool_name,
            status.value,
            idempotent=True,
        )

    async def seed_or_sync(self, authoritative_pins: Sequence[ToolPinRecord]) -> None:
        """Sync baseline pins on boot without clearing QUARANTINED; prune stale pins."""
        sids = [pin.server_id for pin in authoritative_pins]
        tids = [pin.tool_name for pin in authoritative_pins]

        async def _tx(conn: asyncpg.Connection) -> None:
            await conn.execute("LOCK TABLE tool_pins IN SHARE ROW EXCLUSIVE MODE")
            for pin in authoritative_pins:
                await conn.execute(
                    "INSERT INTO tool_pins (server_id, tool_name, sha256_digest, status) "
                    "VALUES ($1, $2, $3, $4) "
                    "ON CONFLICT (server_id, tool_name) DO UPDATE "
                    "SET sha256_digest = EXCLUDED.sha256_digest",
                    pin.server_id,
                    pin.tool_name,
                    pin.sha256_digest,
                    pin.status.value,
                )
            if authoritative_pins:
                await conn.execute(
                    "DELETE FROM tool_pins AS t "
                    "WHERE NOT EXISTS ("
                    "SELECT 1 FROM UNNEST($1::text[], $2::text[]) AS a(sid, tid) "
                    "WHERE a.sid = t.server_id AND a.tid = t.tool_name"
                    ")",
                    sids,
                    tids,
                )
            else:
                await conn.execute("DELETE FROM tool_pins")

        await self._pool.run_in_transaction(_tx, idempotent=True)

    async def reset_pins(self, authoritative_pins: Sequence[ToolPinRecord]) -> None:
        """Atomically restore authoritative PINNED baseline (NFR-6 / lab epoch reset)."""
        sids = [pin.server_id for pin in authoritative_pins]
        tids = [pin.tool_name for pin in authoritative_pins]

        async def _tx(conn: asyncpg.Connection) -> None:
            await conn.execute("LOCK TABLE tool_pins IN SHARE ROW EXCLUSIVE MODE")
            for pin in authoritative_pins:
                await conn.execute(
                    "INSERT INTO tool_pins (server_id, tool_name, sha256_digest, status) "
                    "VALUES ($1, $2, $3, $4) "
                    "ON CONFLICT (server_id, tool_name) DO UPDATE "
                    "SET sha256_digest = EXCLUDED.sha256_digest, status = EXCLUDED.status",
                    pin.server_id,
                    pin.tool_name,
                    pin.sha256_digest,
                    ToolPinStatus.PINNED.value,
                )
            if authoritative_pins:
                await conn.execute(
                    "DELETE FROM tool_pins AS t "
                    "WHERE NOT EXISTS ("
                    "SELECT 1 FROM UNNEST($1::text[], $2::text[]) AS a(sid, tid) "
                    "WHERE a.sid = t.server_id AND a.tid = t.tool_name"
                    ")",
                    sids,
                    tids,
                )
            else:
                await conn.execute("DELETE FROM tool_pins")

        await self._pool.run_in_transaction(_tx, idempotent=True)


class InMemoryToolPinRepository:
    """Asyncio-locked in-memory ToolPinRepositoryPort for Tier 1 unit tests."""

    def __init__(self, initial_pins: Sequence[ToolPinRecord] = ()) -> None:
        self._lock = asyncio.Lock()
        self._pins: dict[tuple[str, str], ToolPinRecord] = {
            (p.server_id, p.tool_name): p for p in initial_pins
        }

    async def get_pin(self, server_id: str, tool_name: str) -> ToolPinRecord | None:
        async with self._lock:
            return self._pins.get((server_id, tool_name))

    async def upsert_pin(self, pin: ToolPinRecord) -> None:
        async with self._lock:
            self._pins[(pin.server_id, pin.tool_name)] = pin

    async def set_status(
        self, server_id: str, tool_name: str, status: ToolPinStatus
    ) -> None:
        async with self._lock:
            key = (server_id, tool_name)
            cur = self._pins.get(key)
            if cur is not None:
                self._pins[key] = cur.model_copy(update={"status": status})

    async def seed_or_sync(self, authoritative_pins: Sequence[ToolPinRecord]) -> None:
        async with self._lock:
            new_pins: dict[tuple[str, str], ToolPinRecord] = {}
            for pin in authoritative_pins:
                key = (pin.server_id, pin.tool_name)
                cur = self._pins.get(key)
                if cur is None:
                    new_pins[key] = pin
                else:
                    new_pins[key] = cur.model_copy(update={"sha256_digest": pin.sha256_digest})
            self._pins = new_pins

    async def reset_pins(self, authoritative_pins: Sequence[ToolPinRecord]) -> None:
        async with self._lock:
            self._pins = {
                (p.server_id, p.tool_name): p.model_copy(update={"status": ToolPinStatus.PINNED})
                for p in authoritative_pins
            }
