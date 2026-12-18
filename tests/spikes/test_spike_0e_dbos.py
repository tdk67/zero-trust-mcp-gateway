"""Spike 0E (Milestone D, T-16a): DBOS Transact as the durable run engine.

Verifies with real processes (hard-killed, not mocked), Postgres 16 and OpenBao 2.1 dynamic leases:
  E1  A run resumes after a crash from its last completed step; finished steps never re-run;
      the crashed step re-runs (at-least-once) and the idempotency key keeps its effect single.
  E2  The runtime role has no DDL rights (`run_migrations=False`, schema migrated by the owner).
  E3  Revoking the DB lease mid-run (pg_terminate_backend + DROP ROLE) is survived by fetching
      a fresh lease; the run completes.
  E4  Schedule semantics: an overlapping tick is skipped; ticks missed while the worker was down
      are backfilled and coalesced into exactly one late run.
  E5  A durable approval wait (`recv` with timeout) survives a worker restart, and the decision
      is applied once even if sent twice; an unanswered wait times out.
  E6  Starting a workflow twice with the same ID executes it once.
Observations are printed with the `[Spike0E]` prefix for tests/spikes/RESULTS.md.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import psycopg
import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent.parent


def _dur(spike_cfg: dict[str, Any]) -> dict[str, Any]:
    return spike_cfg["durable"]


def _owner_conn(dur: dict[str, Any]) -> psycopg.Connection:
    return psycopg.connect(
        host=dur["postgres_host_url"], port=dur["postgres_host_port"], dbname=dur["postgres_db"],
        user="postgres", password=os.environ["POSTGRES_PASSWORD"], autocommit=True, connect_timeout=5,
    )


def _bao(dur: dict[str, Any], method: str, path: str, **kw: Any) -> httpx.Response:
    return httpx.request(method, f"{dur['openbao_url']}/v1/{path}",
                         headers={"X-Vault-Token": os.environ["OPENBAO_ROOT_TOKEN"]}, timeout=10, **kw)


def _query(dur: dict[str, Any], sql: str, params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    with _owner_conn(dur) as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchall()


class Worker:
    """A DBOS worker subprocess that prints READY / RESULT lines."""

    def __init__(self, mode: str, run_id: str, env: dict[str, str] | None = None) -> None:
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "tests.spikes.dbos_worker", mode, run_id],
            cwd=ROOT_DIR, env={**os.environ, **(env or {})},
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        self.lines: list[str] = []

    def wait_for(self, prefix: str, timeout: float) -> str | None:
        deadline = time.monotonic() + timeout
        assert self.proc.stdout is not None
        while time.monotonic() < deadline:
            line = self.proc.stdout.readline()
            if not line:
                if self.proc.poll() is not None:
                    return None
                continue
            self.lines.append(line.rstrip())
            if line.startswith(prefix):
                return line[len(prefix):].strip()
        return None

    def kill(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait(timeout=10)

    def tail(self) -> str:
        return "\n".join(self.lines[-25:])


@pytest.fixture(scope="module")
def durable_stack(spike_cfg: dict[str, Any]) -> Iterator[dict[str, Any]]:
    dur = _dur(spike_cfg)
    deadline = time.monotonic() + spike_cfg["timeouts"]["startup_seconds"]
    while True:
        try:
            _query(dur, "SELECT 1")
            if _bao(dur, "GET", "sys/health").status_code == 200:
                break
        except (psycopg.OperationalError, httpx.HTTPError):
            pass
        if time.monotonic() > deadline:
            pytest.fail("spike-postgres / spike-openbao not ready")
        time.sleep(1)

    app, grp = dur["app_schema"], "scheduler_runtime"
    with _owner_conn(dur) as conn:
        conn.execute(f"""
            DO $$ BEGIN
              IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{grp}') THEN CREATE ROLE {grp} NOLOGIN; END IF;
            END $$;
            CREATE SCHEMA IF NOT EXISTS {app};
            DROP TABLE IF EXISTS {app}.attempts, {app}.effects, {app}.runs, {app}.schedules;
            CREATE TABLE {app}.attempts(id bigserial PRIMARY KEY, run_id text, step text, db_user text, at timestamptz DEFAULT now());
            CREATE TABLE {app}.effects(idem_key text PRIMARY KEY, run_id text, step text, at timestamptz DEFAULT now());
            CREATE TABLE {app}.runs(run_id text PRIMARY KEY, schedule text, slot timestamptz, outcome text,
                                    late boolean DEFAULT false, coalesced int DEFAULT 1,
                                    started_at timestamptz, finished_at timestamptz);
            CREATE TABLE {app}.schedules(name text PRIMARY KEY, next_due_at timestamptz,
                                         pending_late boolean DEFAULT false, active_run_id text);
            GRANT USAGE ON SCHEMA {app} TO {grp};
            GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA {app} TO {grp};
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA {app} TO {grp};
            REVOKE CREATE ON SCHEMA public FROM PUBLIC;
        """)
    migrate = Worker("migrate", "na")
    assert migrate.wait_for("READY", dur["worker_ready_timeout_seconds"]) is not None, migrate.tail()
    migrate.proc.wait(timeout=30)
    with _owner_conn(dur) as conn:
        conn.execute(f"""
            GRANT USAGE ON SCHEMA {dur['dbos_schema']} TO {grp};
            GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA {dur['dbos_schema']} TO {grp};
            GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA {dur['dbos_schema']} TO {grp};
            GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA {dur['dbos_schema']} TO {grp};
        """)

    mount = dur["bao_db_mount"]
    _bao(dur, "POST", f"sys/mounts/{mount}", json={"type": "database"})  # 400 if already mounted
    r = _bao(dur, "POST", f"{mount}/config/{dur['bao_db_connection']}", json={
        "plugin_name": "postgresql-database-plugin",
        "allowed_roles": [dur["bao_runtime_role"]],
        "connection_url": f"postgresql://{{{{username}}}}:{{{{password}}}}@{dur['postgres_internal_host']}:5432/{dur['postgres_db']}",
        "username": "postgres", "password": os.environ["POSTGRES_PASSWORD"],
    })
    assert r.status_code in (200, 204), r.text
    r = _bao(dur, "POST", f"{mount}/roles/{dur['bao_runtime_role']}", json={
        "db_name": dur["bao_db_connection"],
        "creation_statements": [
            "CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}' IN ROLE " + grp + ";"
        ],
        "revocation_statements": [
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '{{name}}';",
            "DROP ROLE IF EXISTS \"{{name}}\";",
        ],
        "default_ttl": dur["lease_default_ttl_seconds"], "max_ttl": dur["lease_max_ttl_seconds"],
    })
    assert r.status_code in (200, 204), r.text
    yield dur


def _run_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def test_e1_e2_resume_after_crash_from_last_completed_step(durable_stack: dict[str, Any]) -> None:
    dur, rid = durable_stack, _run_id("resume")
    first = Worker("resume", rid, {"SPIKE_CRASH_AT": "s3"})
    assert first.wait_for("READY", dur["worker_ready_timeout_seconds"]) is not None, first.tail()
    first.wait_for("CRASHING", dur["workflow_timeout_seconds"])
    first.kill()
    second = Worker("recover", rid)
    result = second.wait_for("RESULT", dur["workflow_timeout_seconds"])
    second.kill()
    assert result is not None, second.tail()
    attempts = dict(_query(dur, f"SELECT step, count(*) FROM {dur['app_schema']}.attempts WHERE run_id=%s GROUP BY step", (rid,)))
    effects = dict(_query(dur, f"SELECT step, count(*) FROM {dur['app_schema']}.effects WHERE run_id=%s GROUP BY step", (rid,)))
    can_create = _query(dur, "SELECT bool_or(has_schema_privilege(r.rolname, %s, 'CREATE')) FROM pg_roles r "
                             "WHERE NOT r.rolsuper AND pg_has_role(r.rolname, 'scheduler_runtime', 'MEMBER')",
                        (dur["dbos_schema"],))[0][0]
    print(f"\n[Spike0E] E1 result={result} attempts={attempts} effects={effects}")
    print(f"[Spike0E] E2 runtime lease role can CREATE in dbos schema: {can_create}")
    assert json.loads(result) == ["s1", "s2", "s3"]
    assert attempts == {"s1": 1, "s2": 1, "s3": 2}
    assert effects == {"s1": 1, "s2": 1, "s3": 1}
    assert not can_create


def test_e3_lease_revocation_mid_run(durable_stack: dict[str, Any]) -> None:
    dur, rid = durable_stack, _run_id("rotate")
    w = Worker("rotate", rid)
    assert w.wait_for("READY", dur["worker_ready_timeout_seconds"]) is not None, w.tail()
    time.sleep(4)
    rv = _bao(dur, "PUT", f"sys/leases/revoke-prefix/{dur['bao_db_mount']}/creds/{dur['bao_runtime_role']}")
    result = w.wait_for("RESULT", dur["workflow_timeout_seconds"])
    w.kill()
    assert result is not None, w.tail()
    data = json.loads(result)
    users = [u for (u,) in _query(dur, f"SELECT DISTINCT db_user FROM {dur['app_schema']}.attempts WHERE run_id=%s", (rid,))]
    print(f"\n[Spike0E] E3 revoke-prefix -> {rv.status_code}; steps={len(data['steps'])} leases used by worker={len(data['db_users'])} "
          f"distinct users writing steps={len(users)}")
    assert rv.status_code == 204
    assert len(data["steps"]) == 8
    assert len(data["db_users"]) >= 2


def test_e4_overlap_skip_and_coalesced_late_run(durable_stack: dict[str, Any]) -> None:
    dur, sched = durable_stack, _run_id("sched")
    w = Worker("schedule", sched)
    assert w.wait_for("READY", dur["worker_ready_timeout_seconds"]) is not None, w.tail()
    time.sleep(16)
    w.kill()
    time.sleep(dur["downtime_seconds"])
    w2 = Worker("schedule", sched)
    assert w2.wait_for("READY", dur["worker_ready_timeout_seconds"]) is not None, w2.tail()
    time.sleep(20)
    w2.kill()
    rows = _query(dur, f"SELECT slot, outcome, late, coalesced, started_at, finished_at FROM {dur['app_schema']}.runs "
                       "WHERE schedule=%s ORDER BY slot", (sched,))
    print(f"\n[Spike0E] E4 interval {dur['schedule_interval_seconds']}s, run {dur['schedule_run_seconds']}s, "
          f"worker down {dur['downtime_seconds']}s:")
    for slot, outcome, late, coalesced, started, finished in rows:
        print(f"[Spike0E] E4   slot={slot.time()} {outcome:15s} late={late!s:5s} coalesced={coalesced} "
              f"started={started.time() if started else None} finished={finished.time() if finished else None}")
    executed = [r for r in rows if r[1] == "EXECUTED"]
    overlaps = sum(1 for a, b in zip(executed, executed[1:], strict=False) if a[5] is None or b[4] < a[5])
    late = [r for r in executed if r[2]]
    assert any(r[1] == "SKIPPED_OVERLAP" for r in rows), "an on-time overlapping slot must be skipped"
    assert overlaps == 0, "runs of one schedule must never overlap"
    assert len(late) == 1 and late[0][3] >= 2, "missed slots must coalesce into exactly one late run"
    assert all(r[5] is not None for r in executed[:-1]), "every run, including the one in flight at the crash, finishes"


def test_e5_durable_approval_wait_survives_restart(durable_stack: dict[str, Any]) -> None:
    dur = durable_stack
    timeout = str(dur["recv_timeout_seconds"] * 10)
    rid = _run_id("hitl")
    w = Worker("hitl", rid, {"SPIKE_RECV_TIMEOUT": timeout})
    assert w.wait_for("READY", dur["worker_ready_timeout_seconds"]) is not None, w.tail()
    time.sleep(3)
    w.kill()
    host = Worker("hitl", _run_id("hitl-host"), {"SPIKE_RECV_TIMEOUT": timeout})  # restarted executor recovers rid
    assert host.wait_for("READY", dur["worker_ready_timeout_seconds"]) is not None, host.tail()
    results = []
    for _ in range(2):  # the same decision sent twice (retry) must be applied once
        s = Worker("send", rid, {"SPIKE_MESSAGE": "APPROVED"})
        results.append(s.wait_for("RESULT", dur["workflow_timeout_seconds"]))
        s.kill()
    host.kill()

    rid_to = _run_id("hitl-timeout")
    w3 = Worker("hitl", rid_to, {"SPIKE_RECV_TIMEOUT": str(dur["recv_timeout_seconds"])})
    assert w3.wait_for("READY", dur["worker_ready_timeout_seconds"]) is not None
    time.sleep(2)
    w3.kill()
    time.sleep(dur["recv_timeout_seconds"])
    rec = Worker("recover", rid_to)
    timeout_result = rec.wait_for("RESULT", dur["workflow_timeout_seconds"])
    rec.kill()
    effects = _query(dur, f"SELECT run_id, step FROM {dur['app_schema']}.effects WHERE run_id IN (%s, %s)", (rid, rid_to))
    print(f"\n[Spike0E] E5 decision results={results} timeout result={timeout_result} effects={effects}")
    assert results == ['"DECIDED:APPROVED"', '"DECIDED:APPROVED"']
    assert timeout_result == '"TIMEOUT"'
    assert sorted(s for _, s in effects) == ["DECIDED:APPROVED", "TIMEOUT"]


def test_e6_same_workflow_id_executes_once(durable_stack: dict[str, Any]) -> None:
    dur, rid = durable_stack, _run_id("idem")
    w = Worker("idem", rid)
    assert w.wait_for("RESULT", dur["workflow_timeout_seconds"]) is not None, w.tail()
    w.kill()
    attempts = _query(dur, f"SELECT count(*) FROM {dur['app_schema']}.attempts WHERE run_id=%s", (rid,))[0][0]
    print(f"\n[Spike0E] E6 two starts with the same workflow ID -> step attempts={attempts}")
    assert attempts == 1
