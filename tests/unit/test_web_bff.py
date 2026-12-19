"""T-13a web-bff: PKCE login, refresh rotation, per-purpose exchanges, CSRF/CSP, Inspector.

Also covers the T-UI-1 walkthrough at the HTTP level (login -> claims -> manual action
-> chat -> HITL decision -> Inspector) against mocked Keycloak/APISIX/ai-agent/gateway.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi.testclient import TestClient

from src.shared.config import load_config
from src.shared.errors import TokenInvalid
from src.shared.schemas import ExchangedToken, RequestedTokenType, VerifiedPrincipal
from src.web_bff.main import create_app
from src.web_bff.session_store import SESSION_COOKIE_NAME
from tests.support.clocks import FrozenClock

CFG = load_config(profile="test")
CIDS = CFG.oidc.client_ids
START = datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC)
CSRF = {CFG.session.csrf_header_name: CFG.session.csrf_header_value, "Origin": CFG.session.allowed_origins[0]}


def _user(role: str, exp: int, *, aud: str = CIDS.web_app, azp: str = CIDS.web_app) -> VerifiedPrincipal:
    return VerifiedPrincipal(
        sub=f"{role}-sub",
        azp=azp,
        aud=[aud],
        sid=f"sid-{role}",
        email=f"{role}@support.local",
        email_verified=True,
        roles=frozenset({role}),
        scopes=frozenset({"lab-claims"}),
        effective_permissions=frozenset(),
        exp=exp,
    )


@dataclass
class _Keycloak:
    """Fake IdP + token endpoint: verifies tokens it minted, records exchanges/refreshes."""

    clock: FrozenClock
    role: str
    principals: dict[str, VerifiedPrincipal] = field(default_factory=dict)
    exchanges: list[dict[str, Any]] = field(default_factory=list)
    refreshes: list[str] = field(default_factory=list)
    issued: int = 0
    refresh_ok: bool = True

    def _mint_user(self) -> dict[str, Any]:
        self.issued += 1
        exp = int((self.clock.now() + timedelta(seconds=300)).timestamp())
        token = f"user-{self.issued}"
        self.principals[token] = _user(self.role, exp)
        return {"access_token": token, "refresh_token": f"refresh-{self.issued}"}

    async def verify_access_token(self, token: str, expected_audience: str) -> VerifiedPrincipal:
        p = self.principals.get(token)
        if p is None or expected_audience not in p.aud:
            raise TokenInvalid("unknown token or audience")
        return p

    async def exchange_token(
        self, subject_token: str, audience: str, scope: str, requested_token_type: RequestedTokenType
    ) -> ExchangedToken:
        assert subject_token in self.principals, "exchange must use a live User_Token"
        self.exchanges.append({"audience": audience, "scope": scope, "type": requested_token_type})
        token = f"ex-{audience}-{len(self.exchanges)}"
        exp = int((self.clock.now() + timedelta(seconds=300)).timestamp())
        self.principals[token] = _user(self.role, exp, aud=audience).model_copy(
            update={"scopes": frozenset(scope.split())}
        )
        return ExchangedToken(access_token=token, expires_at=self.clock.now() + timedelta(seconds=300), scope=scope)

    def token_endpoint(self, form: dict[str, list[str]]) -> httpx.Response:
        grant = form["grant_type"][0]
        if grant == "authorization_code":
            assert form["redirect_uri"] == [CFG.oidc.web_app_redirect_uri]
            assert form["code_verifier"][0]
            return httpx.Response(200, json=self._mint_user())
        assert grant == "refresh_token"
        self.refreshes.append(form["refresh_token"][0])
        if not self.refresh_ok:
            return httpx.Response(400, json={"error": "invalid_grant"})
        return httpx.Response(200, json=self._mint_user())


@dataclass
class _Upstreams:
    kc: _Keycloak
    seen: list[tuple[str, str, str]] = field(default_factory=list)
    seen_bodies: list[tuple[str, str, Any]] = field(default_factory=list)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/protocol/openid-connect/token"):
            return self.kc.token_endpoint(parse_qs(request.content.decode()))
        bearer = request.headers["Authorization"].removeprefix("Bearer ")
        self.seen.append((request.method, path, bearer))
        if request.content:
            try:
                self.seen_bodies.append((request.method, path, json.loads(request.content.decode())))
            except ValueError:
                pass
        if path == "/api/v1/grants" and request.method == "POST":
            return httpx.Response(
                201,
                json={
                    "grant_id": "g-1",
                    "status": "PENDING_CONSENT",
                    "authorize_url": "http://localhost:8080/realms/support-lab/protocol/openid-connect/auth?state=st-1",
                    "state": "st-1",
                    "expires_at": "2026-12-19T12:00:00+00:00",
                },
            )
        if path == "/api/v1/grants/callback" and request.method == "POST":
            return httpx.Response(
                200,
                json={"grant_id": "g-1", "status": "ACTIVE"},
            )
        if path == "/api/v1/grants" and request.method == "GET":
            return httpx.Response(200, json=[{"grant_id": "g-1", "status": "ACTIVE"}])
        if path == "/api/v1/grants/g-1" and request.method == "GET":
            return httpx.Response(200, json={"grant_id": "g-1", "status": "ACTIVE"})
        if path == "/api/v1/grants/g-1/revoke" and request.method == "POST":
            return httpx.Response(200, json={"grant_id": "g-1", "status": "REVOKED"})
        if path == "/api/v1/schedules" and request.method == "POST":
            return httpx.Response(201, json={"schedule_id": "s-1", "grant_id": "g-1", "status": "ACTIVE"})
        if path == "/api/v1/schedules" and request.method == "GET":
            return httpx.Response(200, json=[{"schedule_id": "s-1", "grant_id": "g-1", "status": "ACTIVE"}])
        if path == "/api/v1/schedules/s-1" and request.method == "GET":
            return httpx.Response(200, json={"schedule_id": "s-1", "grant_id": "g-1", "status": "ACTIVE"})
        if path in {"/api/v1/schedules/s-1/pause", "/api/v1/schedules/s-1/resume", "/api/v1/schedules/s-1/end"}:
            return httpx.Response(200, json={"schedule_id": "s-1", "status": path.rsplit("/", 1)[1].upper()})
        if path == "/api/v1/schedules/s-1/run-now" and request.method == "POST":
            return httpx.Response(201, json={"run_id": "r-1", "schedule_id": "s-1", "status": "QUEUED"})
        if path == "/api/v1/runs" and request.method == "GET":
            return httpx.Response(200, json=[{"run_id": "r-1", "schedule_id": "s-1", "status": "COMPLETED"}])
        if path == "/api/v1/runs/r-1" and request.method == "GET":
            return httpx.Response(200, json={"run_id": "r-1", "schedule_id": "s-1", "status": "COMPLETED"})
        if path == "/api/v1/chat":
            return httpx.Response(
                200,
                json={
                    "reply": "ok",
                    "tool_calls": [],
                    "tools_discovered": ["tickets-mcp-server.list_my_tickets"],
                    "correlation_id": request.headers["X-Correlation-Id"],
                    "mode": "deterministic",
                    "token_a_summary": {"azp": "ai-agent", "aud": ["mcp-gateway"], "scope": "tickets:read_own", "exp": 1},
                },
            )
        if path == "/api/v1/hitl/pending":
            return httpx.Response(200, json={"approvals": [{"approval_id": "a-1", "ticket_id": "T-002", "amount_cents": 4000}]})
        if path.startswith("/api/v1/hitl/"):
            return httpx.Response(200, json={"approval": {"approval_id": "a-1", "status": "APPROVED"}})
        if path == "/api/v1/telemetry":
            return httpx.Response(200, json={"events": [{"event_id": "e-1", "decision": "ALLOW"}]})
        if request.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(200, json={"tickets": []})


def _bff(role: str = "support_manager") -> tuple[TestClient, _Keycloak, _Upstreams, FrozenClock]:
    clock = FrozenClock(START)
    kc = _Keycloak(clock=clock, role=role)
    upstreams = _Upstreams(kc)
    app = create_app(
        cfg=CFG,
        clock=clock,
        idp=kc,
        client_secret_provider=lambda: asyncio.sleep(0, result="web-app-secret"),
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(upstreams)),
        session_secret="unused-in-test",
    )
    return TestClient(app, base_url=CFG.session.allowed_origins[0]), kc, upstreams, clock


def _login(client: TestClient) -> None:
    login = client.get("/auth/login", follow_redirects=False)
    state = parse_qs(urlparse(login.headers["location"]).query)["state"][0]
    cb = client.get(f"/auth/callback?code=c-1&state={state}", follow_redirects=False)
    assert cb.status_code == 303 and cb.headers["location"] == CFG.session.post_login_redirect_path


def test_login_redirect_uses_pkce_s256_exact_redirect_and_registration_endpoint() -> None:
    client, *_ = _bff()
    with client:
        loc = urlparse(client.get("/auth/login", follow_redirects=False).headers["location"])
        q = parse_qs(loc.query)
        assert loc.path.endswith("/protocol/openid-connect/auth")
        assert q["code_challenge_method"] == ["S256"] and len(q["code_challenge"][0]) == 43
        assert q["redirect_uri"] == [CFG.oidc.web_app_redirect_uri]
        assert q["client_id"] == [CIDS.web_app] and q["state"][0]
        reg = urlparse(client.get("/auth/register", follow_redirects=False).headers["location"])
        assert reg.path.endswith("/protocol/openid-connect/registrations")


def test_callback_rejects_unknown_and_replayed_state_and_sets_hardened_cookie() -> None:
    client, *_ = _bff()
    with client:
        assert client.get("/auth/callback?code=c&state=forged").status_code == 400
        login = client.get("/auth/login", follow_redirects=False)
        state = parse_qs(urlparse(login.headers["location"]).query)["state"][0]
        cb = client.get(f"/auth/callback?code=c&state={state}", follow_redirects=False)
        cookie = cb.headers["set-cookie"].lower()
        assert f"{SESSION_COOKIE_NAME}=" in cookie and "httponly" in cookie and "samesite=lax" in cookie
        assert client.get(f"/auth/callback?code=c&state={state}").status_code == 400  # single-use


def test_me_exposes_decoded_claims_and_role_scopes_never_tokens() -> None:
    client, *_ = _bff("customer")
    with client:
        assert client.get("/api/me").status_code == 401
        _login(client)
        me = client.get("/api/me").json()
        assert me["roles"] == ["customer"]
        assert "tickets:read_own" in me["allowed_scopes"] and "tickets:delete" not in me["allowed_scopes"]
        assert me["csrf_header"] == {"name": CFG.session.csrf_header_name, "value": CFG.session.csrf_header_value}
        assert "user-" not in json.dumps(me) and "refresh-" not in json.dumps(me)


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Origin": CFG.session.allowed_origins[0]},
        {CFG.session.csrf_header_name: CFG.session.csrf_header_value, "Origin": "https://evil.example"},
        {CFG.session.csrf_header_name: CFG.session.csrf_header_value},
    ],
)
def test_state_changing_requests_without_same_origin_proof_are_403(headers: dict[str, str]) -> None:
    client, _, upstreams, _ = _bff()
    with client:
        _login(client)
        r = client.post("/api/chat", json={"prompt": "hi"}, headers=headers)
        assert r.status_code == 403 and r.json()["error_code"] == "CSRF_REJECTED"
        assert upstreams.seen == []


def test_sec_fetch_site_same_origin_is_accepted_without_origin() -> None:
    client, *_ = _bff()
    with client:
        _login(client)
        headers = {CFG.session.csrf_header_name: CFG.session.csrf_header_value, "Sec-Fetch-Site": "same-origin"}
        assert client.post("/api/chat", json={"prompt": "hi"}, headers=headers).status_code == 200


def test_csp_and_hardening_headers_on_ui_and_api() -> None:
    client, *_ = _bff()
    with client:
        index = client.get("/")
        assert index.status_code == 200 and "<title>" in index.text
        for resp in (index, client.get("/api/me")):
            assert resp.headers["Content-Security-Policy"] == CFG.session.content_security_policy
            assert resp.headers["X-Frame-Options"] == "DENY"
            assert resp.headers["X-Content-Type-Options"] == "nosniff"
        assert "frame-ancestors 'none'" in CFG.session.content_security_policy
        assert client.get("/docs").status_code == 404


def test_refresh_rotation_keeps_session_alive_and_never_reuses_refresh_tokens() -> None:
    client, kc, upstreams, clock = _bff()
    with client:
        _login(client)
        clock.advance(295)  # inside cache_safety_margin of the 300 s User_Token
        assert client.get("/api/tickets/mine").status_code == 200
        clock.advance(295)
        assert client.get("/api/tickets/mine").status_code == 200
        assert kc.refreshes == ["refresh-1", "refresh-2"]  # each refresh used the rotated token
        assert client.get("/api/me").json()["exp"] > int(START.timestamp()) + 300


def test_failed_refresh_ends_the_session() -> None:
    client, kc, _, clock = _bff()
    with client:
        _login(client)
        kc.refresh_ok = False
        clock.advance(295)
        r = client.get("/api/tickets/mine")
        assert r.status_code == 401 and r.json()["error_code"] == "SESSION_EXPIRED"
        assert client.get("/api/me").status_code == 401


def test_session_idle_timeout() -> None:
    client, _, _, clock = _bff()
    with client:
        _login(client)
        clock.advance(CFG.session.idle_ttl_seconds)
        assert client.get("/api/me").status_code == 401


def test_each_purpose_gets_its_own_audience_scoped_exchange() -> None:
    """Manual_API_Token, Agent_Handoff_Token, HITL_Token, Telemetry_Token (DESIGN §3.2)."""
    client, kc, upstreams, _ = _bff("support_manager")
    with client:
        _login(client)
        client.headers.update(CSRF)
        assert client.delete("/api/tickets/T-005").status_code == 204
        assert client.post("/api/chat", json={"prompt": "hi"}).status_code == 200
        assert client.get("/api/hitl/pending").status_code == 200
        assert client.get("/api/hitl/pending").status_code == 200
        assert client.post("/api/hitl/a-1/approve").status_code == 200
        assert client.get("/api/inspector/telemetry").status_code == 200

    by_aud: dict[str, list[dict[str, Any]]] = {}
    for ex in kc.exchanges:
        by_aud.setdefault(ex["audience"], []).append(ex)
    assert by_aud[CFG.apisix.audience_client_id][0]["scope"] == "aud-tickets-api tickets:delete"
    handoff = by_aud[CIDS.ai_agent][0]
    assert handoff["type"] == RequestedTokenType.REFRESH_TOKEN
    assert "tickets:refund" not in handoff["scope"] and "tickets:delete" not in handoff["scope"]
    assert len(by_aud[CIDS.mcp_gateway_hitl]) == 3  # never cached
    assert all(e["scope"] == f"aud-{CIDS.mcp_gateway_hitl} hitl:decide" for e in by_aud[CIDS.mcp_gateway_hitl])
    assert by_aud[CIDS.mcp_gateway_telemetry][0]["scope"] == f"aud-{CIDS.mcp_gateway_telemetry} audit:read"
    # Each upstream received the token minted for its own audience.
    for _, path, bearer in upstreams.seen:
        if path.startswith("/api/v1/hitl"):
            assert bearer.startswith(f"ex-{CIDS.mcp_gateway_hitl}")
        if path == "/api/v1/telemetry":
            assert bearer.startswith(f"ex-{CIDS.mcp_gateway_telemetry}")


def test_customer_gets_no_hitl_scope() -> None:
    client, kc, *_ = _bff("customer")
    with client:
        _login(client)
        client.get("/api/hitl/pending")
    assert kc.exchanges[-1]["scope"] == f"aud-{CIDS.mcp_gateway_hitl}"


def test_ui_walkthrough_inspector_combines_claims_agent_turn_and_audit_feed() -> None:
    """T-UI-1: login -> chat -> Inspector shows decoded claims, tools/list and the feed."""
    client, *_ = _bff("customer")
    with client:
        _login(client)
        client.headers.update(CSRF)
        chat = client.post("/api/chat", json={"prompt": "List my tickets"}, headers={"X-Correlation-Id": "corr-ui-1"})
        assert chat.status_code == 200
        inspector = client.get("/api/inspector/telemetry?correlation_id=corr-ui-1").json()
        assert inspector["user_token_claims"]["roles"] == ["customer"]
        turn = inspector["last_agent_turn"]
        assert turn["correlation_id"] == "corr-ui-1"
        assert turn["agent_handoff_claims"]["aud"] == [CIDS.ai_agent]
        assert turn["tools_discovered"] == ["tickets-mcp-server.list_my_tickets"]
        assert inspector["events"][0]["decision"] == "ALLOW"
        body = json.dumps(inspector)
        assert "user-" not in body and "ex-" not in body and "refresh-" not in body
        assert client.get("/api/inspector/telemetry?correlation_id=bad id").status_code == 400
        assert client.post("/auth/logout").status_code == 200
        assert client.get("/api/inspector/telemetry").status_code == 401


# ---- T-19a: web-bff scheduler integration ----------------------------------


def test_scheduler_token_exchange_is_scoped_and_never_cached() -> None:
    client, kc, upstreams, _ = _bff("support_agent")
    with client:
        _login(client)
        client.headers.update(CSRF)
        assert client.get("/api/grants").status_code == 200
        assert client.get("/api/grants").status_code == 200
        assert client.get("/api/grants/g-1").status_code == 200
        assert client.post("/api/grants/g-1/revoke").status_code == 200
        assert client.post("/api/schedules", json={"grant_id": "g-1", "interval_seconds": 900}).status_code == 201
        assert client.get("/api/schedules?grant_id=g-1").status_code == 200
        assert client.get("/api/schedules/s-1").status_code == 200
        assert client.post("/api/schedules/s-1/pause").status_code == 200
        assert client.post("/api/schedules/s-1/resume").status_code == 200
        assert client.post("/api/schedules/s-1/end").status_code == 200
        assert client.post("/api/schedules/s-1/run-now").status_code == 201
        assert client.get("/api/runs?schedule_id=s-1").status_code == 200
        assert client.get("/api/runs/r-1").status_code == 200

    sched_ex = [ex for ex in kc.exchanges if ex["audience"] == CIDS.agent_scheduler_api]
    assert len(sched_ex) == 13  # never cached: one fresh exchange per request
    assert all(
        ex["scope"] == f"aud-{CIDS.agent_scheduler_api} grants:manage"
        and ex["type"] == RequestedTokenType.ACCESS_TOKEN
        for ex in sched_ex
    )
    assert len(upstreams.seen) == 13
    assert all(bearer.startswith(f"ex-{CIDS.agent_scheduler_api}") for _, _, bearer in upstreams.seen)


def test_customer_without_grants_manage_is_rejected_403() -> None:
    client, kc, upstreams, _ = _bff("customer")
    with client:
        _login(client)
        client.headers.update(CSRF)
        for method, path, kwargs in [
            ("GET", "/api/grants", {}),
            ("POST", "/api/grants", {"json": {"action": "triage_new_open_tickets", "lifetime_seconds": 3600}}),
            ("GET", "/grants/callback?code=c-1&state=st-1", {}),
            ("GET", "/api/schedules", {}),
            ("POST", "/api/schedules", {"json": {"grant_id": "g-1", "interval_seconds": 900}}),
            ("GET", "/api/runs", {}),
        ]:
            resp = client.request(method, path, **kwargs)
            assert resp.status_code == 403 and resp.json()["error_code"] == "INSUFFICIENT_SCOPE"
    assert kc.exchanges == []
    assert upstreams.seen == []


@pytest.mark.parametrize(
    "path,payload",
    [
        ("/api/grants", {"action": "triage_new_open_tickets", "lifetime_seconds": 3600}),
        ("/api/grants/g-1/revoke", None),
        ("/api/schedules", {"grant_id": "g-1", "interval_seconds": 900}),
        ("/api/schedules/s-1/run-now", None),
    ],
)
def test_scheduler_state_changing_routes_enforce_csrf(path: str, payload: dict[str, Any] | None) -> None:
    client, kc, upstreams, _ = _bff("support_agent")
    with client:
        _login(client)
        r = client.post(path, json=payload) if payload is not None else client.post(path)
        assert r.status_code == 403 and r.json()["error_code"] == "CSRF_REJECTED"
    assert kc.exchanges == []
    assert upstreams.seen == []


def test_grants_callback_binds_single_use_state_to_session() -> None:
    client, kc, upstreams, _ = _bff("support_agent")
    expected_redirect = CFG.oidc.clients[CIDS.agent_scheduler].redirect_uris[0]  # type: ignore[union-attr]
    with client:
        _login(client)
        client.headers.update(CSRF)

        # Missing or unknown state rejected with 403.
        assert client.get("/grants/callback?code=c-1").status_code == 403
        assert client.get("/grants/callback?code=c-1&state=forged").status_code == 403

        # Initiate grant: BFF injects configured redirect_uri and binds returned state.
        created = client.post(
            "/api/grants",
            json={
                "action": "triage_new_open_tickets",
                "lifetime_seconds": 3600,
                "redirect_uri": "https://evil.example/cb",
            },
        )
        assert created.status_code == 201
        body = created.json()
        assert body["authorize_url"]
        assert "refresh-" not in json.dumps(body)
        assert upstreams.seen_bodies[-1] == (
            "POST",
            "/api/v1/grants",
            {
                "action": "triage_new_open_tickets",
                "lifetime_seconds": 3600,
                "redirect_uri": expected_redirect,
            },
        )

        # Valid callback forwards code + state + redirect_uri once and redirects 303 to /.
        cb = client.get("/grants/callback?code=auth-code-1&state=st-1", follow_redirects=False)
        assert cb.status_code == 303 and cb.headers["location"] == CFG.session.post_login_redirect_path
        assert "refresh-" not in cb.text and "refresh-" not in json.dumps(dict(cb.headers))
        assert upstreams.seen_bodies[-1] == (
            "POST",
            "/api/v1/grants/callback",
            {"code": "auth-code-1", "state": "st-1", "redirect_uri": expected_redirect},
        )

        # Replaying the same state is rejected with 403 (single-use).
        replay = client.get("/grants/callback?code=auth-code-1&state=st-1", follow_redirects=False)
        assert replay.status_code == 403 and replay.json()["error_code"] == "INVALID_GRANT_STATE"

        # A second session cannot consume a state belonging to the first session.
        created2 = client.post(
            "/api/grants",
            json={"action": "triage_new_open_tickets", "lifetime_seconds": 3600},
        )
        assert created2.status_code == 201
        _login(client)  # rotates cookie to a brand-new session
        wrong_session = client.get("/grants/callback?code=auth-code-2&state=st-1", follow_redirects=False)
        assert wrong_session.status_code == 403 and wrong_session.json()["error_code"] == "INVALID_GRANT_STATE"

    # Callback was forwarded only once.
    assert [p for m, p, _ in upstreams.seen if p == "/api/v1/grants/callback"] == ["/api/v1/grants/callback"]
