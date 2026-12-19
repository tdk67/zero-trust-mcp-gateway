"""Live Compose end-to-end AT-8 verification against agent-scheduler, DBOS, Keycloak 26.7.5, and gateway."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from bs4 import BeautifulSoup

from src.shared.config import AppConfig
from tests.support.oidc_harness import cookie_header, merge_kc_cookies

pytestmark = pytest.mark.integration


def _complete_keycloak_consent(
    *,
    bff_client: httpx.Client,
    authorize_url: str,
    username: str,
    password: str,
    timeout: float,
) -> httpx.Response:
    """Authenticate (if prompted) and accept the Keycloak consent screen, then follow BFF callback."""
    with httpx.Client(timeout=timeout, follow_redirects=False) as kc:
        jar: dict[str, str] = {}
        resp = kc.get(authorize_url)
        merge_kc_cookies(jar, resp)

        for _ in range(6):
            if resp.status_code in (302, 303):
                loc = resp.headers["location"]
                if "/grants/callback" in loc:
                    return bff_client.get(loc)
                resp = kc.get(loc, headers=cookie_header(jar))
                merge_kc_cookies(jar, resp)
                continue

            assert resp.status_code == 200, f"Unexpected Keycloak page: {resp.status_code} {resp.text[:300]}"
            soup = BeautifulSoup(resp.text, "html.parser")
            login_form = soup.find("form", id="kc-form-login")
            if login_form is not None:
                resp = kc.post(
                    login_form["action"],
                    data={"username": username, "password": password},
                    headers=cookie_header(jar),
                )
                merge_kc_cookies(jar, resp)
                continue

            consent_form = soup.find("form")
            assert consent_form is not None, f"No consent form found: {resp.text[:300]}"
            form_data: dict[str, str] = {}
            for inp in consent_form.find_all("input"):
                name = inp.get("name")
                if not name:
                    continue
                if inp.get("type") in ("hidden", "checkbox", "text"):
                    form_data[name] = str(inp.get("value", "on"))
            form_data["accept"] = "Yes"
            action = consent_form.get("action") or str(resp.url)
            if action.startswith("/"):
                action = f"{resp.url.scheme}://{resp.url.host}:{resp.url.port}{action}"
            resp = kc.post(action, data=form_data, headers=cookie_header(jar))
            merge_kc_cookies(jar, resp)

    raise AssertionError("Keycloak consent flow did not redirect to /grants/callback")


def _wait_for_terminal_run(
    bff_client: httpx.Client,
    bff_base_url: str,
    run_id: str,
    timeout_s: float = 30.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    last: dict[str, Any] = {}
    while time.monotonic() < deadline:
        r = bff_client.get(f"{bff_base_url}/api/runs/{run_id}")
        assert r.status_code == 200, r.text
        last = r.json()
        if last.get("outcome") is not None:
            return last
        time.sleep(0.5)
    raise AssertionError(f"Run {run_id} did not reach terminal outcome within {timeout_s}s: {last}")


def test_at8_7_customer_cannot_create_grant_live(
    bff_base_url: str,
    bff_login: Callable[[str, str | None], httpx.Client],
) -> None:
    """AT-8.7 (live): customer lacks grants:manage and is denied 403 at web-bff."""
    alice = bff_login("alice", None)
    r = alice.post(
        f"{bff_base_url}/api/grants",
        json={"action": "triage_new_open_tickets", "lifetime_seconds": 300},
    )
    assert r.status_code == 403, r.text
    assert r.json()["error_code"] == "INSUFFICIENT_SCOPE"


def test_at8_live_consent_run_now_auto_tick_and_revoke(
    app_cfg: AppConfig,
    bff_base_url: str,
    client_secrets: dict[str, str],
    bff_login: Callable[[str, str | None], httpx.Client],
    query_audit_events: Callable[..., list[dict[str, Any]]],
    reset_lab: Callable[[], dict[str, Any]],
) -> None:
    """Live end-to-end: consent -> ACTIVE -> DBOS run-now triage -> audit -> auto-tick -> revoke."""
    epoch = int(reset_lab()["lab_run_id"])
    pw = client_secrets["user_password"]
    timeout = float(app_cfg.timeouts.http_seconds)
    diana = bff_login("diana", pw)

    # 1. Create pending delegation grant
    create_g = diana.post(
        f"{bff_base_url}/api/grants",
        json={"action": "triage_new_open_tickets", "lifetime_seconds": 300},
    )
    assert create_g.status_code == 201, create_g.text
    grant_id = create_g.json()["grant_id"]
    authorize_url = create_g.json()["authorize_url"]
    assert create_g.json()["status"] == "PENDING_CONSENT"

    try:
        # 2. Complete Keycloak consent screen -> callback activates grant
        cb_r = _complete_keycloak_consent(
            bff_client=diana,
            authorize_url=authorize_url,
            username="diana",
            password=pw,
            timeout=timeout,
        )
        assert cb_r.status_code == 303, cb_r.text

        g_r = diana.get(f"{bff_base_url}/api/grants/{grant_id}")
        assert g_r.status_code == 200, g_r.text
        assert g_r.json()["status"] == "ACTIVE"

        # 3. Create short-interval schedule and trigger run-now (real DBOS workflow)
        sched_r = diana.post(
            f"{bff_base_url}/api/schedules",
            json={"grant_id": grant_id, "interval_seconds": app_cfg.scheduler.min_interval_seconds},
        )
        assert sched_r.status_code == 201, sched_r.text
        schedule_id = sched_r.json()["schedule_id"]

        run_r = diana.post(f"{bff_base_url}/api/schedules/{schedule_id}/run-now")
        assert run_r.status_code == 201, run_r.text
        run_id = run_r.json()["run_id"]
        assert run_r.json()["trigger_type"] == "run_now"

        finished = _wait_for_terminal_run(diana, bff_base_url, run_id, timeout_s=45.0)
        assert finished["outcome"] == "EXECUTED", finished
        report = finished["report"]
        assert report is not None
        assert "access_token" not in str(report)
        assert "refresh_token" not in str(report)

        results_by_tid = {item["ticket_id"]: item["outcome"] for item in report.get("results", [])}
        assert results_by_tid.get("T-001") == "TRIAGED", results_by_tid
        assert results_by_tid.get("T-003") == "NEEDS_HUMAN", results_by_tid

        # Confirm ticket T-001 is actually triaged in tickets-api
        t1_r = diana.get(f"{bff_base_url}/api/tickets/T-001")
        assert t1_r.status_code == 200, t1_r.text
        assert t1_r.json()["ticket"]["status"] == "TRIAGED"

        # Confirm audit trail records trigger_type=run_now + grant/schedule/run IDs
        events = query_audit_events(lab_run_id=epoch, source_layer="mcp-gateway")
        unattended_events = [
            e
            for e in events
            if e.get("grant_id") == grant_id
            and e.get("schedule_id") == schedule_id
            and e.get("run_id") == run_id
            and e.get("trigger_type") == "run_now"
        ]
        assert unattended_events, f"No unattended audit events found for run {run_id}: {events}"

        # 4. Wait for background dispatcher loop to fire at least one scheduled tick automatically
        deadline = time.monotonic() + float(app_cfg.scheduler.min_interval_seconds) + 15.0
        auto_run: dict[str, Any] | None = None
        while time.monotonic() < deadline:
            runs_r = diana.get(f"{bff_base_url}/api/runs", params={"schedule_id": schedule_id})
            assert runs_r.status_code == 200, runs_r.text
            sched_runs = [r for r in runs_r.json() if r.get("trigger_type") == "scheduled"]
            if sched_runs and sched_runs[0].get("outcome") is not None:
                auto_run = sched_runs[0]
                break
            time.sleep(1.0)
        assert auto_run is not None, "Background dispatcher loop did not fire a scheduled run"
        assert auto_run["outcome"] == "EXECUTED", auto_run

        # 5. Revoke grant -> REVOKED, schedule ENDED, run-now rejected
        rev_r = diana.post(f"{bff_base_url}/api/grants/{grant_id}/revoke")
        assert rev_r.status_code == 200, rev_r.text
        assert rev_r.json()["status"] == "REVOKED"

        sched_after = diana.get(f"{bff_base_url}/api/schedules/{schedule_id}")
        assert sched_after.status_code == 200, sched_after.text
        assert sched_after.json()["status"] == "ENDED"

        blocked = diana.post(f"{bff_base_url}/api/schedules/{schedule_id}/run-now")
        assert blocked.status_code == 409, blocked.text
    finally:
        diana.post(f"{bff_base_url}/api/grants/{grant_id}/revoke")
