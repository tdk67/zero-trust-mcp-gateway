"""Spike 0E worker process: a DBOS app run (and hard-killed) by test_spike_0e_dbos.py.

Usage: python -m tests.spikes.dbos_worker <mode> <run_id>
Modes: migrate | resume | rotate | schedule | hitl | idem | send
The system database engine fetches short-lived Postgres credentials from OpenBao on every new
connection that fails to authenticate, so lease revocation (pg_terminate_backend + DROP ROLE)
is survived by reconnecting with a fresh lease.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import psycopg
import sqlalchemy as sa
from dbos import DBOS, DBOSConfig, SetWorkflowID
from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
CFG = json.loads((Path(__file__).resolve().parent / "spike_config.json").read_text(encoding="utf-8"))
DUR = CFG["durable"]
APP = DUR["app_schema"]
load_dotenv(ROOT_DIR / ".env")


def _require(name: str) -> str:
    val = os.environ.get(name)
    if not val:
        raise RuntimeError(f"Missing required env var {name}")
    return val


class BaoCredentials:
    """Caches one dynamic DB lease; fetches a new one when a connect attempt fails."""

    def __init__(self) -> None:
        self._creds: tuple[str, str] | None = None
        self.users_seen: list[str] = []

    def fetch(self) -> tuple[str, str]:
        r = httpx.get(
            f"{DUR['openbao_url']}/v1/{DUR['bao_db_mount']}/creds/{DUR['bao_runtime_role']}",
            headers={"X-Vault-Token": _require("OPENBAO_ROOT_TOKEN")},
            timeout=10,
        )
        r.raise_for_status()
        data = r.json()["data"]
        self._creds = (data["username"], data["password"])
        self.users_seen.append(data["username"])
        return self._creds

    def connect(self) -> psycopg.Connection:
        host, port, db = DUR["postgres_host_url"], DUR["postgres_host_port"], DUR["postgres_db"]
        for attempt in range(2):
            user, pw = self._creds if (self._creds and attempt == 0) else self.fetch()
            try:
                return psycopg.connect(host=host, port=port, dbname=db, user=user, password=pw, connect_timeout=5)
            except psycopg.OperationalError:
                if attempt == 1:
                    raise
        raise RuntimeError("unreachable")


CREDS = BaoCredentials()


def runtime_engine() -> sa.Engine:
    engine = sa.create_engine("postgresql+psycopg://", pool_pre_ping=True, pool_size=4, max_overflow=4)

    @sa.event.listens_for(engine, "do_connect")
    def _do_connect(_dialect: Any, _rec: Any, _cargs: Any, _cparams: Any) -> psycopg.Connection:
        return CREDS.connect()

    return engine


def owner_url() -> str:
    return (
        f"postgresql+psycopg://postgres:{_require('POSTGRES_PASSWORD')}@{DUR['postgres_host_url']}:"
        f"{DUR['postgres_host_port']}/{DUR['postgres_db']}"
    )


def app_exec(sql: str, params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    """Side effects go to the app schema with the same rotating runtime credentials."""
    with CREDS.connect() as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        rows = cur.fetchall() if cur.description else []
        conn.commit()
        return rows


def effect(run_id: str, step: str) -> None:
    """Record an attempt (not idempotent) and apply the effect once (idempotency key)."""
    app_exec(f"INSERT INTO {APP}.attempts(run_id, step, db_user) VALUES (%s, %s, current_user)", (run_id, step))
    app_exec(
        f"INSERT INTO {APP}.effects(idem_key, run_id, step) VALUES (%s, %s, %s) ON CONFLICT (idem_key) DO NOTHING",
        (f"{run_id}:{step}", run_id, step),
    )


@DBOS.step()
def step(run_id: str, name: str, sleep_s: float) -> str:
    app_exec(f"INSERT INTO {APP}.attempts(run_id, step, db_user) VALUES (%s, %s, current_user)", (run_id, name))
    if os.environ.get("SPIKE_CRASH_AT") == name:  # crash only in this process, not on replay
        print(f"CRASHING in {name}", flush=True)
        os._exit(9)
    time.sleep(sleep_s)
    app_exec(
        f"INSERT INTO {APP}.effects(idem_key, run_id, step) VALUES (%s, %s, %s) ON CONFLICT (idem_key) DO NOTHING",
        (f"{run_id}:{name}", run_id, name),
    )
    return name


@DBOS.workflow()
def multi_step(run_id: str, steps: int, sleep_s: float) -> list[str]:
    return [step(run_id, f"s{i}", sleep_s) for i in range(1, steps + 1)]


@DBOS.step()
def mark(run_id: str, column: str) -> None:
    app_exec(f"UPDATE {APP}.runs SET {column} = now() WHERE run_id = %s", (run_id,))


@DBOS.workflow()
def scheduled_run(run_id: str) -> None:
    """The unit of work a schedule triggers (durable: resumes after a crash)."""
    mark(run_id, "started_at")
    DBOS.sleep(DUR["schedule_run_seconds"])
    mark(run_id, "finished_at")


def _active(run_id: str | None) -> bool:
    if run_id is None:
        return False
    st = DBOS.get_workflow_status(run_id)
    return st is not None and st.status in ("PENDING", "ENQUEUED")


def dispatch_once(schedule: str, instance_started: Any) -> None:
    """Quartz-like semantics: DisallowConcurrentExecution + misfire 'fire once now'.

    - due while a run is active and the dispatcher was alive at the due time -> SKIPPED_OVERLAP
    - due before this dispatcher instance started (missed while down) -> one late run, coalescing all missed slots,
      started after any recovered in-flight run completes
    - the run's workflow ID is schedule:slot, so a dispatcher crash between start and bookkeeping
      can never start the same slot twice
    """
    interval = DUR["schedule_interval_seconds"]
    row = app_exec(
        f"SELECT next_due_at, pending_late, active_run_id, now() FROM {APP}.schedules WHERE name=%s",
        (schedule,),
    )[0]
    next_due, pending_late, active_id, now = row
    if next_due > now:
        return
    if not pending_late and next_due < instance_started:
        pending_late = True
        app_exec(f"UPDATE {APP}.schedules SET pending_late = true WHERE name=%s", (schedule,))
    missed_slots = int((now - next_due).total_seconds() // interval) + 1
    following = "%s + make_interval(secs => (%s * (floor(extract(epoch FROM (now() - %s)) / %s) + 1))::double precision)"
    if _active(active_id):
        if pending_late:
            return  # wait for the recovered run; then run once, late
        app_exec(
            f"INSERT INTO {APP}.runs(run_id, schedule, slot, outcome) VALUES (%s, %s, %s, 'SKIPPED_OVERLAP')",
            (f"{schedule}:{next_due.isoformat()}", schedule, next_due),
        )
        app_exec(f"UPDATE {APP}.schedules SET next_due_at = {following} WHERE name=%s",
                 (next_due, interval, next_due, interval, schedule))
        return
    run_id = f"{schedule}:{next_due.isoformat()}"
    app_exec(
        f"INSERT INTO {APP}.runs(run_id, schedule, slot, outcome, late, coalesced) VALUES (%s, %s, %s, 'EXECUTED', %s, %s) "
        "ON CONFLICT (run_id) DO NOTHING",
        (run_id, schedule, next_due, pending_late, missed_slots if pending_late else 1),
    )
    with SetWorkflowID(run_id):
        DBOS.start_workflow(scheduled_run, run_id)
    app_exec(
        f"UPDATE {APP}.schedules SET active_run_id=%s, pending_late=false, next_due_at = {following} WHERE name=%s",
        (run_id, next_due, interval, next_due, interval, schedule),
    )


@DBOS.workflow()
def wait_for_approval(run_id: str, timeout_s: float) -> str:
    msg = DBOS.recv("approval", timeout_seconds=timeout_s)
    outcome = "TIMEOUT" if msg is None else f"DECIDED:{msg}"
    effect(run_id, outcome)
    return outcome


def launch(migrate: bool = False) -> None:
    config: DBOSConfig = {
        "name": "spike-scheduler",
        "executor_id": "spike-exec",
        "dbos_system_schema": DUR["dbos_schema"],
        "run_migrations": migrate,
        "scheduler_polling_interval_sec": 1.0,
        "notification_listener_polling_interval_sec": 0.2,
    }
    if migrate:
        config["system_database_url"] = owner_url()
    else:
        config["system_database_engine"] = runtime_engine()
    DBOS(config=config)
    DBOS.launch()


def main() -> None:
    mode, run_id = sys.argv[1], sys.argv[2]
    launch(migrate=(mode == "migrate"))
    print("READY", flush=True)
    if mode == "migrate":
        DBOS.destroy()
        return
    if mode == "resume":
        with SetWorkflowID(run_id):
            handle = DBOS.start_workflow(multi_step, run_id, 3, 0.2)
        print("RESULT", json.dumps(handle.get_result()), flush=True)
    elif mode == "recover":
        print("RESULT", json.dumps(DBOS.retrieve_workflow(run_id).get_result()), flush=True)
    elif mode == "rotate":
        with SetWorkflowID(run_id):
            handle = DBOS.start_workflow(multi_step, run_id, 8, 1.5)
        result = handle.get_result()
        print("RESULT", json.dumps({"steps": result, "db_users": sorted(set(CREDS.users_seen))}), flush=True)
    elif mode == "schedule":
        instance_started = app_exec("SELECT now()")[0][0]
        app_exec(
            f"INSERT INTO {APP}.schedules(name, next_due_at) VALUES (%s, now()) ON CONFLICT (name) DO NOTHING",
            (run_id,),
        )
        while True:  # keep dispatching until the test kills the process
            dispatch_once(run_id, instance_started)
            time.sleep(DUR["dispatcher_poll_seconds"])
    elif mode == "hitl":
        with SetWorkflowID(run_id):
            DBOS.start_workflow(wait_for_approval, run_id, float(os.environ["SPIKE_RECV_TIMEOUT"]))
        while True:
            time.sleep(1)
    elif mode == "send":
        DBOS.send(run_id, os.environ["SPIKE_MESSAGE"], "approval", idempotency_key=f"{run_id}:decision")
        print("RESULT", json.dumps(DBOS.retrieve_workflow(run_id).get_result()), flush=True)
    elif mode == "idem":
        for _ in range(2):
            with SetWorkflowID(run_id):
                DBOS.start_workflow(multi_step, run_id, 1, 0.1).get_result()
        print("RESULT", json.dumps("done"), flush=True)
    DBOS.destroy()


if __name__ == "__main__":
    main()
