"""Unit tests for T-17c: Idempotency-Key handling, refund <= charge invariant, and customer projection."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from src.shared.config import load_config
from src.shared.errors import UnprocessableEntityError
from src.shared.schemas import AuditDecision
from src.tickets_api.idempotency import compute_request_sha256, execute_idempotent_request
from src.tickets_api.repository import PostgresTicketRepository
from src.tickets_api.seed import build_seed_tickets
from tests.support.clocks import FrozenClock
from tests.unit._tickets_fixtures import _InMemoryTicketRepo, _make_ticket_harness


def test_seed_charge_amount_cents_matches_design_contract() -> None:
    cfg = load_config(profile="test")
    by_id = {t.ticket_id: t.charge_amount_cents for t in build_seed_tickets(cfg)}
    assert by_id == {
        "T-001": 2500,
        "T-002": 4000,
        "T-003": 0,
        "T-004": 2500,
        "T-005": 0,
    }


@pytest.mark.parametrize(
    ("method", "path", "tok", "payload"),
    [
        ("POST", "/api/v1/tickets", "alice-tok", {"subject": "Test", "body": "Body"}),
        (
            "POST",
            "/api/v1/tickets/T-001/triage",
            "diana-tok",
            {"category": "BILLING", "internal_note": "note", "draft_reply": "reply"},
        ),
        (
            "POST",
            "/api/v1/tickets/T-002/refund",
            "bob-tok",
            {"amount_cents": 4000, "reason": "Duplicate"},
        ),
        ("DELETE", "/api/v1/tickets/T-005", "bob-tok", None),
        ("POST", "/api/v1/admin/reset", "admin-tok", None),
    ],
)
def test_missing_or_blank_idempotency_key_returns_400(
    method: str, path: str, tok: str, payload: dict[str, object] | None
) -> None:
    app, *_ = _make_ticket_harness()
    with TestClient(app) as client:
        r_missing = client.request(
            method, path, headers={"Authorization": f"Bearer {tok}"}, json=payload
        )
        assert r_missing.status_code == 400
        assert r_missing.json()["error_code"] == "IDEMPOTENCY_KEY_REQUIRED"

        r_blank = client.request(
            method,
            path,
            headers={"Authorization": f"Bearer {tok}", "Idempotency-Key": "   "},
            json=payload,
        )
        assert r_blank.status_code == 400
        assert r_blank.json()["error_code"] == "IDEMPOTENCY_KEY_REQUIRED"


def test_idempotency_replay_reuse_scoping_and_retention() -> None:
    app, repo, audit, clock, _subs = _make_ticket_harness()
    cfg = load_config(profile="test")
    with TestClient(app) as client:
        # 1. Create with key -> replay returns exact same ticket without creating a second one
        first = client.post(
            "/api/v1/tickets",
            headers={"Authorization": "Bearer alice-tok", "Idempotency-Key": "key-create-1"},
            json={"subject": "Original", "body": "Body"},
        )
        assert first.status_code == 201
        created_id = first.json()["ticket"]["ticket_id"]

        replay = client.post(
            "/api/v1/tickets",
            headers={"Authorization": "Bearer alice-tok", "Idempotency-Key": "key-create-1"},
            json={"subject": "Original", "body": "Body"},
        )
        assert replay.status_code == 201
        assert replay.json() == first.json()
        assert len(repo._tickets) == 6  # 5 seeded + 1 created

        # 2. Same key + different payload -> 422 IDEMPOTENCY_KEY_REUSED
        reused = client.post(
            "/api/v1/tickets",
            headers={"Authorization": "Bearer alice-tok", "Idempotency-Key": "key-create-1"},
            json={"subject": "Changed", "body": "Body"},
        )
        assert reused.status_code == 422
        assert reused.json()["error_code"] == "IDEMPOTENCY_KEY_REUSED"

        # 3. Same key + different endpoint -> 422 IDEMPOTENCY_KEY_REUSED
        reused_path = client.delete(
            f"/api/v1/tickets/{created_id}",
            headers={"Authorization": "Bearer alice-tok", "Idempotency-Key": "key-create-1"},
        )
        assert reused_path.status_code == 422
        assert reused_path.json()["error_code"] == "IDEMPOTENCY_KEY_REUSED"

        # 4. Different principal using same key string does not collide
        other_user = client.post(
            "/api/v1/tickets",
            headers={"Authorization": "Bearer diana-tok", "Idempotency-Key": "key-create-1"},
            json={"subject": "Staff ticket", "body": "Different caller"},
        )
        assert other_user.status_code == 201
        assert other_user.json()["ticket"]["ticket_id"] != created_id

        # 5. Refund replay returns stored 200 without raising 409 ALREADY_REFUNDED
        ref_first = client.post(
            "/api/v1/tickets/T-001/refund",
            headers={"Authorization": "Bearer bob-tok", "Idempotency-Key": "key-refund-1"},
            json={"amount_cents": 2500, "reason": "Duplicate"},
        )
        assert ref_first.status_code == 200
        ref_replay = client.post(
            "/api/v1/tickets/T-001/refund",
            headers={"Authorization": "Bearer bob-tok", "Idempotency-Key": "key-refund-1"},
            json={"amount_cents": 2500, "reason": "Duplicate"},
        )
        assert ref_replay.status_code == 200
        assert ref_replay.json() == ref_first.json()

        # 6. DELETE 204 replay does not return 404
        del_first = client.delete(
            "/api/v1/tickets/T-005",
            headers={"Authorization": "Bearer bob-tok", "Idempotency-Key": "key-del-1"},
        )
        assert del_first.status_code == 204
        del_replay = client.delete(
            "/api/v1/tickets/T-005",
            headers={"Authorization": "Bearer bob-tok", "Idempotency-Key": "key-del-1"},
        )
        assert del_replay.status_code == 204

        # 7. Admin reset replay returns stored epoch without bumping twice
        rst_first = client.post(
            "/api/v1/admin/reset",
            headers={"Authorization": "Bearer admin-tok", "Idempotency-Key": "key-rst-1"},
        )
        assert rst_first.status_code == 200
        assert rst_first.json() == {"lab_run_id": 2}
        rst_replay = client.post(
            "/api/v1/admin/reset",
            headers={"Authorization": "Bearer admin-tok", "Idempotency-Key": "key-rst-1"},
        )
        assert rst_replay.status_code == 200
        assert rst_replay.json() == {"lab_run_id": 2}
        assert audit.epoch == 2

        # 8. After retention window expires, key may be reused cleanly
        clock.advance(timedelta(seconds=cfg.idempotency.retention_seconds + 1).total_seconds())
        after_expiry = client.post(
            "/api/v1/tickets",
            headers={"Authorization": "Bearer alice-tok", "Idempotency-Key": "key-create-1"},
            json={"subject": "Fresh after expiry", "body": "Body"},
        )
        assert after_expiry.status_code == 201


def test_refund_cannot_exceed_charge_amount_cents() -> None:
    app, repo, audit, *_ = _make_ticket_harness()
    with TestClient(app) as client:
        over_charge = client.post(
            "/api/v1/tickets/T-001/refund",
            headers={
                "Authorization": "Bearer bob-tok",
                "Idempotency-Key": "k-over-1",
                "X-Correlation-Id": "corr-over",
            },
            json={"amount_cents": 2501, "reason": "Too high"},
        )
        assert over_charge.status_code == 422
        assert over_charge.json()["error_code"] == "REFUND_EXCEEDS_CHARGE"
        assert repo._tickets["T-001"].status.value == "OPEN"
        assert any(
            e.correlation_id == "corr-over"
            and e.decision == AuditDecision.DENY
            and e.reason_code == "REFUND_EXCEEDS_CHARGE"
            for e in audit.events
        )

        zero_charge = client.post(
            "/api/v1/tickets/T-003/refund",
            headers={"Authorization": "Bearer bob-tok", "Idempotency-Key": "k-zero-1"},
            json={"amount_cents": 1, "reason": "No charge"},
        )
        assert zero_charge.status_code == 422
        assert zero_charge.json()["error_code"] == "REFUND_EXCEEDS_CHARGE"

        exact = client.post(
            "/api/v1/tickets/T-001/refund",
            headers={"Authorization": "Bearer bob-tok", "Idempotency-Key": "k-exact-1"},
            json={"amount_cents": 2500, "reason": "Full refund"},
        )
        assert exact.status_code == 200
        assert exact.json()["ticket"]["refund_amount_cents"] == 2500


def test_postgres_repository_refund_exceeds_charge_rolls_back_jti() -> None:
    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    t1 = next(t for t in build_seed_tickets(cfg) if t.ticket_id == "T-001")

    class _FakeConn:
        def __init__(self) -> None:
            self.committed_jtis: set[str] = set()
            self.staged_jtis: set[str] = set()

        async def fetchrow(self, query: str, *args: object) -> dict[str, object] | None:
            del args
            if "FOR UPDATE" in query:
                return {
                    "ticket_id": t1.ticket_id,
                    "owner_sub": t1.owner_sub,
                    "owner_email": t1.owner_email,
                    "subject": t1.subject,
                    "body": t1.body,
                    "status": "OPEN",
                    "category": None,
                    "charge_amount_cents": t1.charge_amount_cents,
                    "internal_note": None,
                    "draft_reply": None,
                    "refund_amount_cents": None,
                    "refunded_by_sub": None,
                    "refunded_at": None,
                    "created_at": t1.created_at,
                }
            raise AssertionError("UPDATE must not run when refund exceeds charge")

        async def execute(self, query: str, *args: object) -> str:
            if "INSERT INTO consumed_hitl_jtis" in query:
                self.staged_jtis.add(str(args[0]))
            return "INSERT 0 1"

    class _FakePool:
        def __init__(self, conn: _FakeConn) -> None:
            self.conn = conn

        async def run_in_transaction(self, fn: object, *, idempotent: bool = False) -> object:
            del idempotent
            self.conn.staged_jtis.clear()
            try:
                res = await fn(self.conn)  # type: ignore[operator]
            except BaseException:
                self.conn.staged_jtis.clear()
                raise
            self.conn.committed_jtis.update(self.conn.staged_jtis)
            return res

    conn = _FakeConn()
    repo = PostgresTicketRepository(pool=_FakePool(conn), cfg=cfg, clock=clock)  # type: ignore[arg-type]
    with pytest.raises(UnprocessableEntityError) as exc:
        asyncio.run(repo.refund_with_assertion("T-001", 2501, "bob-sub", clock.now(), "jti-over"))
    assert exc.value.code == "REFUND_EXCEEDS_CHARGE"
    assert "jti-over" not in conn.committed_jtis


def test_customer_projection_omits_internal_note_and_draft_reply() -> None:
    app, *_ = _make_ticket_harness()
    with TestClient(app) as client:
        tri = client.post(
            "/api/v1/tickets/T-001/triage",
            headers={"Authorization": "Bearer diana-tok", "Idempotency-Key": "k-proj-tri"},
            json={
                "category": "BILLING",
                "internal_note": "Secret staff note",
                "draft_reply": "Unapproved draft reply",
            },
        )
        assert tri.status_code == 200
        assert tri.json()["ticket"]["internal_note"] == "Secret staff note"
        assert tri.json()["ticket"]["draft_reply"] == "Unapproved draft reply"

        # Staff with tickets:read_all still sees internal fields
        staff_one = client.get("/api/v1/tickets/T-001", headers={"Authorization": "Bearer diana-tok"})
        assert staff_one.status_code == 200
        assert staff_one.json()["ticket"]["internal_note"] == "Secret staff note"
        assert staff_one.json()["ticket"]["draft_reply"] == "Unapproved draft reply"

        # Customer with only tickets:read_own does NOT receive internal_note or draft_reply
        cust_one = client.get("/api/v1/tickets/T-001", headers={"Authorization": "Bearer alice-tok"})
        assert cust_one.status_code == 200
        cust_ticket = cust_one.json()["ticket"]
        assert "internal_note" not in cust_ticket
        assert "draft_reply" not in cust_ticket
        assert cust_ticket["charge_amount_cents"] == 2500

        cust_mine = client.get("/api/v1/tickets/mine", headers={"Authorization": "Bearer alice-tok"})
        assert cust_mine.status_code == 200
        for t in cust_mine.json()["tickets"]:
            assert "internal_note" not in t
            assert "draft_reply" not in t


def test_atomic_idempotency_concurrency_failure_release_and_prune() -> None:
    from src.shared.errors import ConflictError
    from src.shared.schemas import VerifiedPrincipal

    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    repo = _InMemoryTicketRepo(cfg, clock)
    principal = VerifiedPrincipal(
        sub="alice-sub",
        azp="web-app",
        aud=["tickets-api"],
        email="alice@support.local",
        email_verified=True,
        roles=frozenset({"customer"}),
        scopes=frozenset({"tickets:create"}),
        effective_permissions=frozenset({"tickets:create"}),
        exp=int((clock.now() + timedelta(minutes=5)).timestamp()),
    )

    entered = asyncio.Event()
    release = asyncio.Event()
    executions = 0

    async def _slow_action() -> tuple[int, dict[str, object]]:
        nonlocal executions
        executions += 1
        entered.set()
        await release.wait()
        return 201, {"ok": True}

    async def _race() -> tuple[tuple[int, dict[str, object] | None], str]:
        task1 = asyncio.create_task(
            execute_idempotent_request(
                repo=repo,
                clock=clock,
                retention_seconds=cfg.idempotency.retention_seconds,
                in_progress_timeout_seconds=cfg.idempotency.in_progress_timeout_seconds,
                statement_timeout_seconds=cfg.idempotency.tx_statement_timeout_seconds,
                principal=principal,
                idempotency_key="race-key-1",
                method="POST",
                path="/api/v1/tickets",
                payload={"subject": "Race", "body": "Body"},
                action=_slow_action,
            )
        )
        await entered.wait()
        second_err = ""
        try:
            await execute_idempotent_request(
                repo=repo,
                clock=clock,
                retention_seconds=cfg.idempotency.retention_seconds,
                in_progress_timeout_seconds=cfg.idempotency.in_progress_timeout_seconds,
                statement_timeout_seconds=cfg.idempotency.tx_statement_timeout_seconds,
                principal=principal,
                idempotency_key="race-key-1",
                method="POST",
                path="/api/v1/tickets",
                payload={"subject": "Race", "body": "Body"},
                action=_slow_action,
            )
        except ConflictError as exc:
            second_err = exc.code
        release.set()
        res1 = await task1
        return res1, second_err

    res1, second_err = asyncio.run(_race())
    assert executions == 1
    assert res1 == (201, {"ok": True})
    assert second_err == "IDEMPOTENCY_IN_PROGRESS"

    # Failed action releases IN_PROGRESS reservation so a subsequent retry succeeds.
    async def _fail_once() -> tuple[int, dict[str, object]]:
        raise RuntimeError("transient db error")

    async def _succeed() -> tuple[int, dict[str, object]]:
        return 201, {"retried": True}

    with pytest.raises(RuntimeError, match="transient"):
        asyncio.run(
            execute_idempotent_request(
                repo=repo,
                clock=clock,
                retention_seconds=cfg.idempotency.retention_seconds,
                in_progress_timeout_seconds=cfg.idempotency.in_progress_timeout_seconds,
                statement_timeout_seconds=cfg.idempotency.tx_statement_timeout_seconds,
                principal=principal,
                idempotency_key="fail-key-1",
                method="POST",
                path="/api/v1/tickets",
                payload={"subject": "Retry", "body": "Body"},
                action=_fail_once,
            )
        )
    retry_res = asyncio.run(
        execute_idempotent_request(
            repo=repo,
            clock=clock,
            retention_seconds=cfg.idempotency.retention_seconds,
            in_progress_timeout_seconds=cfg.idempotency.in_progress_timeout_seconds,
            statement_timeout_seconds=cfg.idempotency.tx_statement_timeout_seconds,
            principal=principal,
            idempotency_key="fail-key-1",
            method="POST",
            path="/api/v1/tickets",
            payload={"subject": "Retry", "body": "Body"},
            action=_succeed,
        )
    )
    assert retry_res == (201, {"retried": True})

    # Prune deletes only expired records.
    clock.advance(timedelta(seconds=cfg.idempotency.retention_seconds + 1).total_seconds())
    asyncio.run(
        execute_idempotent_request(
            repo=repo,
            clock=clock,
            retention_seconds=cfg.idempotency.retention_seconds,
            in_progress_timeout_seconds=cfg.idempotency.in_progress_timeout_seconds,
            statement_timeout_seconds=cfg.idempotency.tx_statement_timeout_seconds,
            principal=principal,
            idempotency_key="fresh-key-1",
            method="POST",
            path="/api/v1/tickets",
            payload={"subject": "Fresh", "body": "Body"},
            action=_succeed,
        )
    )
    pruned = asyncio.run(
        repo.prune_expired_idempotency_keys(
            now=clock.now(),
            retention_seconds=cfg.idempotency.retention_seconds,
            in_progress_timeout_seconds=cfg.idempotency.in_progress_timeout_seconds,
        )
    )
    assert pruned == 2
    assert list(repo._idempotency.keys()) == [("fresh-key-1", "alice-sub", "web-app")]


def test_orphaned_in_progress_key_reclaimed_after_lease_timeout() -> None:
    from src.shared.errors import ConflictError
    from src.shared.schemas import VerifiedPrincipal

    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))
    repo = _InMemoryTicketRepo(cfg, clock)
    principal = VerifiedPrincipal(
        sub="alice-sub",
        azp="web-app",
        aud=["tickets-api"],
        email="alice@support.local",
        email_verified=True,
        roles=frozenset({"customer"}),
        scopes=frozenset({"tickets:create"}),
        effective_permissions=frozenset({"tickets:create"}),
        exp=int((clock.now() + timedelta(minutes=5)).timestamp()),
    )
    calls = 0

    async def _action() -> tuple[int, dict[str, object]]:
        nonlocal calls
        calls += 1
        return 201, {"attempt": calls}

    won, _ = asyncio.run(
        repo.reserve_idempotency_key(
            key="orphan-key",
            principal_sub=principal.sub,
            azp=principal.azp,
            request_sha256=compute_request_sha256(
                method="POST",
                path="/api/v1/tickets",
                payload={"subject": "Orphan", "body": "Body"},
            ),
            reservation_id="res-orphan-1",
            now=clock.now(),
            retention_seconds=cfg.idempotency.retention_seconds,
            in_progress_timeout_seconds=cfg.idempotency.in_progress_timeout_seconds,
        )
    )
    assert won is True

    # Before lease expiry -> 409 IDEMPOTENCY_IN_PROGRESS.
    clock.advance(cfg.idempotency.in_progress_timeout_seconds - 1)
    with pytest.raises(ConflictError) as exc:
        asyncio.run(
            execute_idempotent_request(
                repo=repo,
                clock=clock,
                retention_seconds=cfg.idempotency.retention_seconds,
                in_progress_timeout_seconds=cfg.idempotency.in_progress_timeout_seconds,
                statement_timeout_seconds=cfg.idempotency.tx_statement_timeout_seconds,
                principal=principal,
                idempotency_key="orphan-key",
                method="POST",
                path="/api/v1/tickets",
                payload={"subject": "Orphan", "body": "Body"},
                action=_action,
            )
        )
    assert exc.value.code == "IDEMPOTENCY_IN_PROGRESS"

    # Past lease expiry (still well before retention_seconds) -> reclaimed and executed once.
    clock.advance(2)
    res1 = asyncio.run(
        execute_idempotent_request(
            repo=repo,
            clock=clock,
            retention_seconds=cfg.idempotency.retention_seconds,
            in_progress_timeout_seconds=cfg.idempotency.in_progress_timeout_seconds,
            statement_timeout_seconds=cfg.idempotency.tx_statement_timeout_seconds,
            principal=principal,
            idempotency_key="orphan-key",
            method="POST",
            path="/api/v1/tickets",
            payload={"subject": "Orphan", "body": "Body"},
            action=_action,
        )
    )
    assert res1 == (201, {"attempt": 1})
    assert calls == 1

    # COMPLETED key is NOT reclaimed after in_progress_timeout_seconds; it replays.
    clock.advance(cfg.idempotency.in_progress_timeout_seconds + 5)
    replay = asyncio.run(
        execute_idempotent_request(
            repo=repo,
            clock=clock,
            retention_seconds=cfg.idempotency.retention_seconds,
            in_progress_timeout_seconds=cfg.idempotency.in_progress_timeout_seconds,
            statement_timeout_seconds=cfg.idempotency.tx_statement_timeout_seconds,
            principal=principal,
            idempotency_key="orphan-key",
            method="POST",
            path="/api/v1/tickets",
            payload={"subject": "Orphan", "body": "Body"},
            action=_action,
        )
    )
    assert replay == (201, {"attempt": 1})
    assert calls == 1

    # Prune deletes stale IN_PROGRESS rows while preserving fresh IN_PROGRESS and unexpired COMPLETED.
    won_stale, _ = asyncio.run(
        repo.reserve_idempotency_key(
            key="stale-ip",
            principal_sub=principal.sub,
            azp=principal.azp,
            request_sha256="d" * 64,
            reservation_id="res-stale-1",
            now=clock.now(),
            retention_seconds=cfg.idempotency.retention_seconds,
            in_progress_timeout_seconds=cfg.idempotency.in_progress_timeout_seconds,
        )
    )
    assert won_stale is True
    clock.advance(cfg.idempotency.in_progress_timeout_seconds + 1)
    won_fresh, _ = asyncio.run(
        repo.reserve_idempotency_key(
            key="fresh-ip",
            principal_sub=principal.sub,
            azp=principal.azp,
            request_sha256="g" * 64,
            reservation_id="res-fresh-1",
            now=clock.now(),
            retention_seconds=cfg.idempotency.retention_seconds,
            in_progress_timeout_seconds=cfg.idempotency.in_progress_timeout_seconds,
        )
    )
    assert won_fresh is True
    pruned = asyncio.run(
        repo.prune_expired_idempotency_keys(
            now=clock.now(),
            retention_seconds=cfg.idempotency.retention_seconds,
            in_progress_timeout_seconds=cfg.idempotency.in_progress_timeout_seconds,
        )
    )
    assert pruned == 1
    remaining_keys = {k[0] for k in repo._idempotency}
    assert remaining_keys == {"orphan-key", "fresh-ip"}


def test_postgres_idempotency_uses_do_nothing_not_do_update() -> None:
    from pathlib import Path

    repo_src = Path("src/tickets_api/repository.py").read_text(encoding="utf-8")
    assert "ON CONFLICT (key, principal_sub, azp) DO NOTHING" in repo_src
    assert "DO UPDATE" not in repo_src


def test_fenced_reclaim_rolls_back_slow_original_and_preserves_retry() -> None:
    from src.shared.errors import ConflictError
    from src.shared.schemas import VerifiedPrincipal

    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC))
    repo = _InMemoryTicketRepo(cfg, clock)
    principal = VerifiedPrincipal(
        sub="alice-sub",
        azp="web-app",
        aud=["tickets-api"],
        email="alice@support.local",
        email_verified=True,
        roles=frozenset({"customer"}),
        scopes=frozenset({"tickets:create"}),
        effective_permissions=frozenset({"tickets:create"}),
        exp=int((clock.now() + timedelta(minutes=5)).timestamp()),
    )
    orig_entered = asyncio.Event()
    orig_resume = asyncio.Event()

    async def _slow_orig() -> tuple[int, dict[str, object]]:
        orig_entered.set()
        await orig_resume.wait()
        created = await repo.create_ticket("alice-sub", "alice@support.local", "Slow", "Body")
        return 201, {"ticket_id": created.ticket_id}

    async def _fast_retry() -> tuple[int, dict[str, object]]:
        created = await repo.create_ticket("alice-sub", "alice@support.local", "Retry", "Body")
        return 201, {"ticket_id": created.ticket_id}

    async def _scenario() -> tuple[tuple[int, dict[str, object] | None], str]:
        orig_task = asyncio.create_task(
            execute_idempotent_request(
                repo=repo,
                clock=clock,
                retention_seconds=cfg.idempotency.retention_seconds,
                in_progress_timeout_seconds=cfg.idempotency.in_progress_timeout_seconds,
                statement_timeout_seconds=cfg.idempotency.tx_statement_timeout_seconds,
                principal=principal,
                idempotency_key="fence-key-1",
                method="POST",
                path="/api/v1/tickets",
                payload={"subject": "Same", "body": "Body"},
                action=_slow_orig,
            )
        )
        await orig_entered.wait()
        clock.advance(cfg.idempotency.in_progress_timeout_seconds + 1)
        retry_res = await execute_idempotent_request(
            repo=repo,
            clock=clock,
            retention_seconds=cfg.idempotency.retention_seconds,
            in_progress_timeout_seconds=cfg.idempotency.in_progress_timeout_seconds,
            statement_timeout_seconds=cfg.idempotency.tx_statement_timeout_seconds,
            principal=principal,
            idempotency_key="fence-key-1",
            method="POST",
            path="/api/v1/tickets",
            payload={"subject": "Same", "body": "Body"},
            action=_fast_retry,
        )
        orig_resume.set()
        orig_err = ""
        try:
            await orig_task
        except ConflictError as exc:
            orig_err = exc.code
        return retry_res, orig_err

    retry_res, orig_err = asyncio.run(_scenario())
    assert orig_err == "IDEMPOTENCY_RESERVATION_LOST"
    assert retry_res[0] == 201
    # Only the retry's ticket exists; slow original rolled back and did not touch COMPLETED row.
    assert len(repo._tickets) == 6
    assert any(t.subject == "Retry" for t in repo._tickets.values())
    assert not any(t.subject == "Slow" for t in repo._tickets.values())
    stored = repo._idempotency[("fence-key-1", "alice-sub", "web-app")]
    assert stored.status.value == "COMPLETED"
    assert stored.response_body == retry_res[1]


def test_postgres_idempotent_tx_sets_statement_timeout_and_fences_update() -> None:
    from src.shared.errors import ConflictError

    cfg = load_config(profile="test")
    clock = FrozenClock(datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC))

    class _FakeConn:
        def __init__(self) -> None:
            self.statements: list[tuple[str, tuple[object, ...]]] = []

        async def execute(self, query: str, *args: object) -> str:
            self.statements.append((query, args))
            if query.startswith("UPDATE idempotency_keys"):
                return "UPDATE 0"
            return "OK"

    class _FakePool:
        def __init__(self) -> None:
            self.conn = _FakeConn()
            self.rolled_back = False

        async def run_in_transaction(self, fn: object, **_kw: object) -> object:
            try:
                return await fn(self.conn)  # type: ignore[operator]
            except BaseException:
                self.rolled_back = True
                raise

    pool = _FakePool()
    repo = PostgresTicketRepository(pool=pool, cfg=cfg, clock=clock)  # type: ignore[arg-type]

    async def _noop() -> tuple[int, dict[str, object]]:
        return 201, {"ok": True}

    with pytest.raises(ConflictError) as exc:
        asyncio.run(
            repo.run_in_idempotent_transaction(
                key="k-fence",
                principal_sub="u1",
                azp="web-app",
                request_sha256="a" * 64,
                reservation_id="res-stale",
                now=clock.now(),
                statement_timeout_seconds=5,
                allow_missing_reservation=False,
                action=_noop,
            )
        )
    assert exc.value.code == "IDEMPOTENCY_RESERVATION_LOST"
    assert pool.rolled_back is True
    assert pool.conn.statements[0][0] == "SET LOCAL statement_timeout = 5000"
    assert "AND reservation_id = $8" in pool.conn.statements[1][0]
