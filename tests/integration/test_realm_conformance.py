"""T-02c Shipping-Realm & APISIX Conformance Gate (re-proving Spike 0A/0B + parameter routing)."""

from __future__ import annotations

import base64
import json
import os
import time
from collections.abc import Callable
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt import PyJWKClient

from src.shared.config import AppConfig
from tests.support.oidc_harness import (
    REFRESH_TOKEN_TYPE,
    KeycloakAdminClient,
    decode_unverified,
    headless_pkce_login,
    mint_chain,
    token_exchange,
)

pytestmark = pytest.mark.integration

OIDC_BASELINE_SCOPES = {"openid", "email", "profile"}


def _op_scopes(claims: dict[str, Any]) -> set[str]:
    return set(claims.get("scope", "").split()) - OIDC_BASELINE_SCOPES


def _verify_shipping_jwt(cfg: AppConfig, token: str, expected_aud: str) -> dict[str, Any]:
    jwk_client = PyJWKClient(cfg.oidc.jwks_uri)
    signing_key = jwk_client.get_signing_key_from_jwt(token)
    return jwt.decode(
        token,
        signing_key.key,
        algorithms=["RS256"],
        audience=expected_aud,
        issuer=cfg.oidc.issuer,
    )


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _exchange_or_assert(
    cfg: AppConfig,
    client_secrets: dict[str, str],
    requester_cid: str,
    subject_token: str,
    audience: str,
    scope: str,
    req_type: str | None = None,
) -> str:
    r = token_exchange(
        cfg,
        requester_cid,
        client_secrets[requester_cid],
        subject_token,
        audience,
        scope=scope,
        requested_token_type=req_type,
    )
    assert r.status_code == 200, f"Exchange {requester_cid}->{audience} failed: {r.status_code} {r.text}"
    return r.json()["access_token"]


def test_shipping_preseeded_login_and_unified_issuer(
    app_cfg: AppConfig,
    client_secrets: dict[str, str],
    kc_admin: KeycloakAdminClient,
) -> None:
    tok = headless_pkce_login(
        app_cfg, client_secrets["web-app"], "bob", client_secrets["user_password"]
    )
    claims = _verify_shipping_jwt(app_cfg, tok["access_token"], "web-app")
    aud_val = claims["aud"] if isinstance(claims["aud"], list) else [claims["aud"]]

    assert claims["iss"] == app_cfg.oidc.issuer
    assert claims.get("sub")
    assert claims["email_verified"] is True
    assert "support_manager" in claims.get("realm_access", {}).get("roles", [])
    assert claims["azp"] == "web-app"
    assert set(aud_val) == {"web-app"}
    assert claims.get("sid")

    bob_uid = kc_admin.find_user_id("bob")
    assert bob_uid is not None
    sessions = kc_admin.get_user_sessions(bob_uid)
    assert claims["sid"] in {s["id"] for s in sessions}


def test_shipping_full_8_token_classes_4hop_exchange(
    app_cfg: AppConfig,
    client_secrets: dict[str, str],
    kc_admin: KeycloakAdminClient,
) -> None:
    chain = mint_chain(app_cfg, client_secrets, "bob", op_scope="tickets:read_all")
    u_claims = decode_unverified(chain["user_tok"])
    c = app_cfg.oidc.clients

    checks = [
        ("0.User_Token", chain["user_tok"], "web-app", "web-app", None, c["web-app"].access_token_lifespan_seconds),
        ("1a.Manual_API", chain["manual_api"], "tickets-api", "web-app", {"tickets:read_all"}, c["web-app"].access_token_lifespan_seconds),
        ("1b.HITL_Token", chain["hitl_tok"], "mcp-gateway-hitl", "web-app", {"hitl:decide"}, c["web-app"].access_token_lifespan_seconds),
        ("1c.Telemetry", chain["telemetry_tok"], "mcp-gateway-telemetry", "web-app", {"audit:read"}, c["web-app"].access_token_lifespan_seconds),
        (
            "1d.Agent_Handoff",
            chain["agent_handoff"],
            "ai-agent",
            "web-app",
            {"tickets:read_own", "tickets:create", "tickets:read_all", "tickets:triage"},
            c["web-app"].access_token_lifespan_seconds,
        ),
        (
            "2.Token_A_Hop1",
            chain["tok_a"],
            "mcp-gateway",
            "ai-agent",
            {"tickets:read_own", "tickets:create", "tickets:read_all", "tickets:triage"},
            c["ai-agent"].access_token_lifespan_seconds,
        ),
        ("3.Token_G_Hop2", chain["tok_g"], "tickets-mcp-server", "mcp-gateway", {"tickets:read_all"}, c["mcp-gateway"].access_token_lifespan_seconds),
        ("4.Token_B_Hop3", chain["tok_b"], "tickets-api", "tickets-mcp-server", {"tickets:read_all"}, c["tickets-mcp-server"].access_token_lifespan_seconds),
    ]

    sids: list[Any] = []
    for label, token, exp_aud, exp_azp, exp_scopes, exp_ttl in checks:
        cl = _verify_shipping_jwt(app_cfg, token, exp_aud)
        aud_val = cl["aud"] if isinstance(cl["aud"], list) else [cl["aud"]]
        assert cl["azp"] == exp_azp, f"{label} expected azp={exp_azp}, got {cl['azp']}"
        assert set(aud_val) == {exp_aud}, f"{label} expected aud={{{exp_aud}}}, got {aud_val}"
        assert cl.get("email_verified") is True
        assert "support_manager" in cl.get("realm_access", {}).get("roles", [])
        assert cl["exp"] - cl["iat"] == exp_ttl
        if exp_scopes is not None:
            assert _op_scopes(cl) == exp_scopes
        sids.append(cl.get("sid"))

    bob_uid = kc_admin.find_user_id("bob")
    assert bob_uid is not None
    assert u_claims.get("sid") in {s["id"] for s in kc_admin.get_user_sessions(bob_uid)}
    assert all(s == u_claims.get("sid") for s in sids)


def test_shipping_hop2_refund_upscope_and_ai_agent_denial(
    app_cfg: AppConfig,
    client_secrets: dict[str, str],
) -> None:
    pw = client_secrets["user_password"]
    user_tok = headless_pkce_login(app_cfg, client_secrets["web-app"], "bob", pw)["access_token"]
    handoff = _exchange_or_assert(
        app_cfg,
        client_secrets,
        "web-app",
        user_tok,
        "ai-agent",
        "aud-ai-agent tickets:read_own tickets:create tickets:read_all tickets:triage",
        REFRESH_TOKEN_TYPE,
    )

    for forbidden_scope in ("tickets:refund", "tickets:delete"):
        r_bad = token_exchange(
            app_cfg,
            "ai-agent",
            client_secrets["ai-agent"],
            handoff,
            "mcp-gateway",
            f"aud-mcp-gateway {forbidden_scope}",
        )
        assert r_bad.status_code == 400
        assert r_bad.json().get("error") == "invalid_scope"

    tok_a = _exchange_or_assert(
        app_cfg,
        client_secrets,
        "ai-agent",
        handoff,
        "mcp-gateway",
        "aud-mcp-gateway tickets:read_own tickets:create tickets:read_all tickets:triage",
        REFRESH_TOKEN_TYPE,
    )
    tok_g = _exchange_or_assert(
        app_cfg,
        client_secrets,
        "mcp-gateway",
        tok_a,
        "tickets-mcp-server",
        "aud-tickets-mcp-server tickets:refund",
        REFRESH_TOKEN_TYPE,
    )
    assert _op_scopes(decode_unverified(tok_g)) == {"tickets:refund"}

    tok_b = _exchange_or_assert(
        app_cfg,
        client_secrets,
        "tickets-mcp-server",
        tok_g,
        "tickets-api",
        "aud-tickets-api tickets:refund",
    )
    assert _op_scopes(decode_unverified(tok_b)) == {"tickets:refund"}


def test_shipping_role_gated_scope_omission(
    app_cfg: AppConfig,
    client_secrets: dict[str, str],
) -> None:
    pw = client_secrets["user_password"]

    alice_tok = headless_pkce_login(app_cfg, client_secrets["web-app"], "alice", pw)["access_token"]
    r_alice = token_exchange(
        app_cfg,
        "web-app",
        client_secrets["web-app"],
        alice_tok,
        "tickets-api",
        "aud-tickets-api tickets:read_own tickets:refund tickets:delete tickets:read_all hitl:decide",
    )
    assert r_alice.status_code == 200
    alice_claims = decode_unverified(r_alice.json()["access_token"])
    assert alice_claims["realm_access"]["roles"] == ["customer"]
    assert _op_scopes(alice_claims) == {"tickets:read_own"}

    diana_tok = headless_pkce_login(app_cfg, client_secrets["web-app"], "diana", pw)["access_token"]
    handoff = _exchange_or_assert(
        app_cfg,
        client_secrets,
        "web-app",
        diana_tok,
        "ai-agent",
        "aud-ai-agent tickets:read_own tickets:create tickets:read_all tickets:triage",
        REFRESH_TOKEN_TYPE,
    )
    tok_a = _exchange_or_assert(
        app_cfg,
        client_secrets,
        "ai-agent",
        handoff,
        "mcp-gateway",
        "aud-mcp-gateway tickets:read_own tickets:create tickets:read_all tickets:triage",
        REFRESH_TOKEN_TYPE,
    )
    tok_g = _exchange_or_assert(
        app_cfg,
        client_secrets,
        "mcp-gateway",
        tok_a,
        "tickets-mcp-server",
        "aud-tickets-mcp-server tickets:read_all tickets:refund",
        REFRESH_TOKEN_TYPE,
    )
    assert _op_scopes(decode_unverified(tok_g)) == {"tickets:read_all"}

    tok_b = _exchange_or_assert(
        app_cfg,
        client_secrets,
        "tickets-mcp-server",
        tok_g,
        "tickets-api",
        "aud-tickets-api tickets:read_all tickets:refund",
    )
    assert _op_scopes(decode_unverified(tok_b)) == {"tickets:read_all"}


def test_shipping_apisix_negative_jwts(
    app_cfg: AppConfig,
    client_secrets: dict[str, str],
    apisix_base_url: str,
    ephemeral_user: Callable[[str, str | None], str],
) -> None:
    uname = ephemeral_user("conf_jwt", "support_manager")
    toks = mint_chain(app_cfg, client_secrets, uname, op_scope="tickets:read_all")
    url = f"{apisix_base_url}/api/v1/tickets"
    timeout = float(app_cfg.timeouts.http_seconds)

    r_ok = httpx.get(
        url,
        headers={
            "Authorization": f"Bearer {toks['tok_b']}",
            "X-Verified-Sub": "forged-admin-sub",
            "X-Verified-Azp": "web-app",
            "X-RateLimit-Key": "forged:key",
        },
        timeout=timeout,
    )
    assert r_ok.status_code == 200

    # Unauthenticated -> 401
    assert httpx.get(url, timeout=timeout).status_code == 401

    # Wrong audience + invalid X-Correlation-Id -> 403 AUDIENCE_MISMATCH + "apisix-edge"
    r_bad_aud = httpx.get(
        url,
        headers={
            "Authorization": f"Bearer {toks['tok_a']}",
            "X-Correlation-Id": "bad_corr id!",
        },
        timeout=timeout,
    )
    assert r_bad_aud.status_code == 403
    assert "application/json" in r_bad_aud.headers.get("content-type", "")
    assert r_bad_aud.json()["error_code"] == "AUDIENCE_MISMATCH"
    assert r_bad_aud.json()["correlation_id"] == "apisix-edge"

    # Valid X-Correlation-Id is preserved
    r_good_corr = httpx.get(
        url,
        headers={
            "Authorization": f"Bearer {toks['tok_a']}",
            "X-Correlation-Id": "corr-abc-123",
        },
        timeout=timeout,
    )
    assert r_good_corr.status_code == 403
    assert r_good_corr.json()["correlation_id"] == "corr-abc-123"

    # Tampered payload -> 401
    hdr_b64, pay_b64, sig_b64 = toks["tok_b"].split(".")
    pad = "=" * ((4 - len(pay_b64) % 4) % 4)
    pay_obj = json.loads(base64.urlsafe_b64decode(pay_b64 + pad))
    pay_obj["sub"] = "tampered-sub-id"
    tampered = f"{hdr_b64}.{_b64url_encode(json.dumps(pay_obj, separators=(',', ':')).encode('utf-8'))}.{sig_b64}"
    assert httpx.get(url, headers={"Authorization": f"Bearer {tampered}"}, timeout=timeout).status_code == 401

    # alg: none -> 401
    none_hdr = _b64url_encode(json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8"))
    none_pay = _b64url_encode(
        json.dumps(
            {
                "iss": app_cfg.oidc.issuer,
                "sub": "forged-sub",
                "azp": "web-app",
                "aud": "tickets-api",
                "email_verified": True,
                "scope": "openid tickets:read_all",
                "exp": int(time.time()) + 300,
            }
        ).encode("utf-8")
    )
    assert httpx.get(url, headers={"Authorization": f"Bearer {none_hdr}.{none_pay}."}, timeout=timeout).status_code == 401

    # Foreign RSA keypair -> 401
    foreign_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    foreign_jwt = jwt.encode(
        {
            "iss": app_cfg.oidc.issuer,
            "sub": "foreign-sub",
            "azp": "web-app",
            "aud": "tickets-api",
            "email_verified": True,
            "scope": "openid tickets:read_all",
            "iat": int(time.time()),
            "exp": int(time.time()) + 300,
        },
        foreign_priv,
        algorithm="RS256",
        headers={"kid": "foreign-key-1"},
    )
    assert httpx.get(url, headers={"Authorization": f"Bearer {foreign_jwt}"}, timeout=timeout).status_code == 401

    # Shipping 5s test-short-ttl client -> real expired JWT rejected with 401 (iat_slack: 1)
    short_user_tok = headless_pkce_login(
        app_cfg,
        client_secrets["test-short-ttl"],
        uname,
        client_secrets["user_password"],
        scope="openid aud-test-short-ttl",
        client_id="test-short-ttl",
    )["access_token"]
    exp_tok = _exchange_or_assert(
        app_cfg,
        client_secrets,
        "test-short-ttl",
        short_user_tok,
        "tickets-api",
        "aud-tickets-api tickets:read_all",
    )
    exp_claims = decode_unverified(exp_tok)
    assert exp_claims["exp"] - exp_claims["iat"] == 5
    wait_s = max(0.0, (exp_claims["exp"] + 2.0) - time.time())
    if wait_s > 0:
        time.sleep(wait_s)
    assert httpx.get(url, headers={"Authorization": f"Bearer {exp_tok}"}, timeout=timeout).status_code == 401


def test_shipping_apisix_parameter_route_matching(
    app_cfg: AppConfig,
    client_secrets: dict[str, str],
    apisix_base_url: str,
) -> None:
    pw = client_secrets["user_password"]
    timeout = float(app_cfg.timeouts.http_seconds)
    bob_tok = headless_pkce_login(app_cfg, client_secrets["web-app"], "bob", pw)["access_token"]
    alice_tok = headless_pkce_login(app_cfg, client_secrets["web-app"], "alice", pw)["access_token"]
    lab_tok = headless_pkce_login(
        app_cfg,
        client_secrets["lab-admin"],
        "lab-admin",
        pw,
        scope="openid aud-tickets-api tickets:admin_reset",
        client_id="lab-admin",
    )["access_token"]

    def _bob_api(scope: str) -> str:
        return _exchange_or_assert(
            app_cfg, client_secrets, "web-app", bob_tok, "tickets-api", f"aud-tickets-api {scope}"
        )

    alice_own = _exchange_or_assert(
        app_cfg, client_secrets, "web-app", alice_tok, "tickets-api", "aud-tickets-api tickets:read_own"
    )
    bob_read_all = _bob_api("tickets:read_all")
    bob_triage = _bob_api("tickets:triage")
    bob_refund = _bob_api("tickets:refund")
    bob_delete = _bob_api("tickets:delete")

    # GET /api/v1/tickets/mine -> priority 10 static route (tickets:read_own required)
    assert httpx.get(f"{apisix_base_url}/api/v1/tickets/mine", headers={"Authorization": f"Bearer {alice_own}"}, timeout=timeout).status_code == 200
    assert httpx.get(f"{apisix_base_url}/api/v1/tickets/mine", headers={"Authorization": f"Bearer {bob_read_all}"}, timeout=timeout).status_code == 403

    # GET /api/v1/tickets/:ticket_id -> any_of(tickets:read_all, tickets:read_own)
    assert httpx.get(f"{apisix_base_url}/api/v1/tickets/T-001", headers={"Authorization": f"Bearer {alice_own}"}, timeout=timeout).status_code == 200
    assert httpx.get(f"{apisix_base_url}/api/v1/tickets/T-001", headers={"Authorization": f"Bearer {bob_read_all}"}, timeout=timeout).status_code == 200
    r_bad_one = httpx.get(f"{apisix_base_url}/api/v1/tickets/T-001", headers={"Authorization": f"Bearer {bob_triage}"}, timeout=timeout)
    assert r_bad_one.status_code == 403
    assert r_bad_one.json()["error_code"] == "INSUFFICIENT_SCOPE"

    # POST /api/v1/tickets/:ticket_id/triage -> tickets:triage
    triage_body = {"category": "BUG", "internal_note": "check", "draft_reply": "ok"}
    r_triage = httpx.post(
        f"{apisix_base_url}/api/v1/tickets/T-001/triage",
        headers={"Authorization": f"Bearer {bob_triage}"},
        json=triage_body,
        timeout=timeout,
    )
    assert r_triage.status_code not in (401, 403, 404)
    assert httpx.post(
        f"{apisix_base_url}/api/v1/tickets/T-001/triage",
        headers={"Authorization": f"Bearer {bob_read_all}"},
        json=triage_body,
        timeout=timeout,
    ).status_code == 403

    # POST /api/v1/tickets/:ticket_id/refund -> tickets:refund
    refund_body = {"amount_cents": 1000, "reason": "Conformance check"}
    r_refund = httpx.post(
        f"{apisix_base_url}/api/v1/tickets/T-002/refund",
        headers={"Authorization": f"Bearer {bob_refund}"},
        json=refund_body,
        timeout=timeout,
    )
    assert r_refund.status_code not in (401, 403, 404)
    assert httpx.post(
        f"{apisix_base_url}/api/v1/tickets/T-002/refund",
        headers={"Authorization": f"Bearer {bob_triage}"},
        json=refund_body,
        timeout=timeout,
    ).status_code == 403

    # DELETE /api/v1/tickets/:ticket_id vs DELETE /api/v1/tickets/T-1/triage -> 404 (H-1)
    assert httpx.delete(
        f"{apisix_base_url}/api/v1/tickets/T-005",
        headers={"Authorization": f"Bearer {bob_read_all}"},
        timeout=timeout,
    ).status_code == 403
    assert httpx.delete(
        f"{apisix_base_url}/api/v1/tickets/T-1/triage",
        headers={"Authorization": f"Bearer {bob_delete}"},
        timeout=timeout,
    ).status_code == 404

    # POST /api/v1/admin/reset -> tickets:admin_reset
    assert httpx.post(
        f"{apisix_base_url}/api/v1/admin/reset",
        headers={"Authorization": f"Bearer {bob_delete}"},
        timeout=timeout,
    ).status_code == 403
    assert httpx.post(
        f"{apisix_base_url}/api/v1/admin/reset",
        headers={"Authorization": f"Bearer {lab_tok}"},
        timeout=timeout,
    ).status_code not in (401, 403, 404)


@pytest.mark.skipif(
    os.getenv("CONFORMANCE_WHOAMI_STUB") != "1",
    reason="Requires whoami echo stub (tests/integration/compose.conformance.yml)",
)
def test_shipping_apisix_whoami_header_stripping_and_delete_route(
    app_cfg: AppConfig,
    client_secrets: dict[str, str],
    apisix_base_url: str,
    ephemeral_user: Callable[[str, str | None], str],
) -> None:
    """Unconditionally verify APISIX header stripping and DELETE routing against the whoami stub."""
    uname = ephemeral_user("conf_whoami", "support_manager")
    toks = mint_chain(app_cfg, client_secrets, uname, op_scope="tickets:read_all")
    claims_b = decode_unverified(toks["tok_b"])
    timeout = float(app_cfg.timeouts.http_seconds)

    r_ok = httpx.get(
        f"{apisix_base_url}/api/v1/tickets",
        headers={
            "Authorization": f"Bearer {toks['tok_b']}",
            "X-Verified-Sub": "forged-admin-sub",
            "X-Verified-Azp": "web-app",
            "X-RateLimit-Key": "forged:key",
        },
        timeout=timeout,
    )
    assert r_ok.status_code == 200
    assert "text/plain" in r_ok.headers.get("content-type", "")
    assert f"X-Verified-Sub: {claims_b['sub']}" in r_ok.text
    assert f"X-Verified-Azp: {claims_b['azp']}" in r_ok.text
    assert "forged-admin-sub" not in r_ok.text
    assert "X-Access-Token" not in r_ok.text

    bob_tok = headless_pkce_login(
        app_cfg, client_secrets["web-app"], "bob", client_secrets["user_password"]
    )["access_token"]
    bob_delete = _exchange_or_assert(
        app_cfg, client_secrets, "web-app", bob_tok, "tickets-api", "aud-tickets-api tickets:delete"
    )
    r_del = httpx.delete(
        f"{apisix_base_url}/api/v1/tickets/T-005",
        headers={"Authorization": f"Bearer {bob_delete}"},
        timeout=timeout,
    )
    assert r_del.status_code == 200
    assert "text/plain" in r_del.headers.get("content-type", "")


def test_shipping_apisix_shared_group_rate_limit_sub_azp(
    app_cfg: AppConfig,
    client_secrets: dict[str, str],
    apisix_base_url: str,
    ephemeral_user: Callable[[str, str | None], str],
) -> None:
    uname = ephemeral_user("conf_rl", "support_manager")
    toks = mint_chain(app_cfg, client_secrets, uname, op_scope="tickets:read_all tickets:read_own")
    limit = app_cfg.rate_limits.apisix.count
    timeout = float(app_cfg.timeouts.http_seconds)
    urls = [f"{apisix_base_url}/api/v1/tickets", f"{apisix_base_url}/api/v1/tickets/mine"]

    with httpx.Client(timeout=timeout) as client:
        for i in range(limit):
            r = client.get(
                urls[i % len(urls)],
                headers={"Authorization": f"Bearer {toks['manual_api']}"},
            )
            assert r.status_code == 200, f"Request {i + 1} failed: {r.status_code} {r.text}"

        r_429 = client.get(urls[1], headers={"Authorization": f"Bearer {toks['manual_api']}"})
        assert r_429.status_code == 429

        # Same user's Token_B (different azp) must not be throttled
        r_other_azp = client.get(urls[0], headers={"Authorization": f"Bearer {toks['tok_b']}"})
        assert r_other_azp.status_code == 200
