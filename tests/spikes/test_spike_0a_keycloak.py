"""Spike 0A: Empirical verification of Keycloak 26.2.5 V2 4-hop Token Exchange & Mailpit."""

from __future__ import annotations

import json
import secrets
import statistics
import time
from typing import Any

import httpx
import jwt
from bs4 import BeautifulSoup
from jwt import PyJWKClient

from tests.support.oidc_harness import (
    REFRESH_TOKEN_TYPE,
    KeycloakAdminClient,
    cookie_header,
    decode_unverified,
    headless_pkce_attempt_login,
    headless_pkce_login,
    merge_kc_cookies,
    mint_chain,
    start_authorize,
    token_exchange,
)

OIDC_BASELINE_SCOPES = {"openid", "email", "profile"}


def _op_scopes(claims: dict[str, Any]) -> set[str]:
    return set(claims.get("scope", "").split()) - OIDC_BASELINE_SCOPES


def _verify_signature_and_claims(cfg: dict[str, Any], token: str, expected_aud: str) -> dict[str, Any]:
    jwks_url = f"{cfg['keycloak_front_url']}/realms/{cfg['realm']}/protocol/openid-connect/certs"
    jwk_client = PyJWKClient(jwks_url)
    signing_key = jwk_client.get_signing_key_from_jwt(token)
    return jwt.decode(
        token,
        signing_key.key,
        algorithms=["RS256"],
        audience=expected_aud,
        issuer=cfg["expected_issuer"],
    )


def test_preseeded_login_and_unified_issuer(
    spike_cfg: dict[str, Any], spike_secrets: dict[str, str], kc_admin: KeycloakAdminClient
) -> None:
    web_app = spike_cfg["clients"]["web_app"]
    tok = headless_pkce_login(
        spike_cfg, spike_secrets[web_app], "bob", spike_secrets["user_password"]
    )
    claims = _verify_signature_and_claims(spike_cfg, tok["access_token"], web_app)
    aud_val = claims["aud"] if isinstance(claims["aud"], list) else [claims["aud"]]
    print(
        "\n[Spike0A] Bob User_Token claims:",
        {k: claims.get(k) for k in ("iss", "sub", "sid", "aud", "azp", "email_verified", "realm_access", "scope")},
    )
    assert claims["iss"] == spike_cfg["expected_issuer"]
    assert claims.get("sub"), "Expected non-empty sub claim"
    assert claims["email_verified"] is True
    assert "support_manager" in claims.get("realm_access", {}).get("roles", [])
    assert claims["azp"] == web_app
    assert set(aud_val) == {web_app}
    assert claims.get("sid"), "Expected sid claim on interactive User_Token"

    bob_uid = kc_admin.find_user_id("bob")
    assert bob_uid is not None
    sessions = kc_admin.get_user_sessions(bob_uid)
    assert claims["sid"] in {s["id"] for s in sessions}, (
        f"Token sid={claims['sid']} did not match Keycloak sessions={[s['id'] for s in sessions]}"
    )


def test_full_8_token_classes_4hop_exchange(
    spike_cfg: dict[str, Any], spike_secrets: dict[str, str], kc_admin: KeycloakAdminClient
) -> None:
    c = spike_cfg["clients"]
    lifespans = spike_cfg["client_access_token_lifespans_seconds"]
    chain = mint_chain(spike_cfg, spike_secrets, "bob", op_scope="tickets:read_all")
    u_claims = decode_unverified(chain["user_tok"])

    checks = [
        ("0.User_Token", chain["user_tok"], c["web_app"], c["web_app"], None, lifespans["web_app"]),
        ("1a.Manual_API", chain["manual_api"], c["tickets_api"], c["web_app"], {"tickets:read_all"}, lifespans["web_app"]),
        ("1b.HITL_Token", chain["hitl_tok"], c["mcp_gateway_hitl"], c["web_app"], {"hitl:decide"}, lifespans["web_app"]),
        ("1c.Telemetry", chain["telemetry_tok"], c["mcp_gateway_telemetry"], c["web_app"], {"audit:read"}, lifespans["web_app"]),
        ("1d.Agent_Handoff", chain["agent_handoff"], c["ai_agent"], c["web_app"], {"tickets:read_own", "tickets:create", "tickets:read_all", "tickets:triage"}, lifespans["web_app"]),
        ("2.Token_A_Hop1", chain["tok_a"], c["mcp_gateway"], c["ai_agent"], {"tickets:read_own", "tickets:create", "tickets:read_all", "tickets:triage"}, lifespans["ai_agent"]),
        ("3.Token_G_Hop2", chain["tok_g"], c["tickets_mcp_server"], c["mcp_gateway"], {"tickets:read_all"}, lifespans["mcp_gateway"]),
        ("4.Token_B_Hop3", chain["tok_b"], c["tickets_api"], c["tickets_mcp_server"], {"tickets:read_all"}, lifespans["tickets_mcp_server"]),
    ]

    sid_survival: dict[str, Any] = {}
    for label, token, exp_aud, exp_azp, exp_op_scopes, exp_ttl in checks:
        cl = _verify_signature_and_claims(spike_cfg, token, exp_aud)
        aud_val = cl["aud"] if isinstance(cl["aud"], list) else [cl["aud"]]
        roles = cl.get("realm_access", {}).get("roles", [])
        sid_survival[label] = cl.get("sid")
        if label in ("2.Token_A_Hop1", "4.Token_B_Hop3"):
            print(f"\n[Spike0A] {label} full payload:\n{json.dumps(cl, indent=2)}")
        assert cl["azp"] == exp_azp
        assert set(aud_val) == {exp_aud}, f"{label} expected singleton aud={{{exp_aud}}}, got {aud_val}"
        assert cl.get("email_verified") is True
        assert "support_manager" in roles
        assert cl["exp"] - cl["iat"] == exp_ttl, f"{label} expected TTL {exp_ttl}s, got {cl['exp'] - cl['iat']}s"
        if exp_op_scopes is not None:
            assert _op_scopes(cl) == exp_op_scopes, (
                f"{label} expected op scopes {exp_op_scopes}, got {_op_scopes(cl)}"
            )

    bob_uid = kc_admin.find_user_id("bob")
    assert bob_uid is not None
    session_ids = {s["id"] for s in kc_admin.get_user_sessions(bob_uid)}
    assert u_claims.get("sid") in session_ids
    assert all(v == u_claims.get("sid") for v in sid_survival.values()), (
        f"sid did NOT survive all 4 hops identically: {sid_survival}"
    )


def test_hop2_refund_upscope_and_ai_agent_denial(
    spike_cfg: dict[str, Any], spike_secrets: dict[str, str]
) -> None:
    c = spike_cfg["clients"]
    pw = spike_secrets["user_password"]
    user_tok = headless_pkce_login(spike_cfg, spike_secrets[c["web_app"]], "bob", pw)["access_token"]
    handoff = token_exchange(
        spike_cfg,
        c["web_app"],
        spike_secrets[c["web_app"]],
        user_tok,
        c["ai_agent"],
        f"aud-{c['ai_agent']} tickets:read_own tickets:create tickets:read_all tickets:triage",
        REFRESH_TOKEN_TYPE,
    ).json()["access_token"]

    # ai-agent MUST be rejected with 400 invalid_scope when requesting tickets:refund or tickets:delete
    r_bad_refund = token_exchange(
        spike_cfg,
        c["ai_agent"],
        spike_secrets[c["ai_agent"]],
        handoff,
        c["mcp_gateway"],
        f"aud-{c['mcp_gateway']} tickets:refund",
    )
    assert r_bad_refund.status_code == 400, f"Expected 400 for refund, got {r_bad_refund.status_code}: {r_bad_refund.text}"
    assert r_bad_refund.json().get("error") == "invalid_scope"

    r_bad_del = token_exchange(
        spike_cfg,
        c["ai_agent"],
        spike_secrets[c["ai_agent"]],
        handoff,
        c["mcp_gateway"],
        f"aud-{c['mcp_gateway']} tickets:delete",
    )
    assert r_bad_del.status_code == 400, f"Expected 400 for delete, got {r_bad_del.status_code}: {r_bad_del.text}"
    assert r_bad_del.json().get("error") == "invalid_scope"

    # Hop 1 normal Token_A -> Hop 2 mcp-gateway requests optional tickets:refund ONLY
    tok_a = token_exchange(
        spike_cfg,
        c["ai_agent"],
        spike_secrets[c["ai_agent"]],
        handoff,
        c["mcp_gateway"],
        f"aud-{c['mcp_gateway']} tickets:read_own tickets:create tickets:read_all tickets:triage",
        REFRESH_TOKEN_TYPE,
    ).json()["access_token"]
    r_hop2_refund = token_exchange(
        spike_cfg,
        c["mcp_gateway"],
        spike_secrets[c["mcp_gateway"]],
        tok_a,
        c["tickets_mcp_server"],
        f"aud-{c['tickets_mcp_server']} tickets:refund",
        REFRESH_TOKEN_TYPE,
    )
    assert r_hop2_refund.status_code == 200, f"Hop 2 refund upscope failed: {r_hop2_refund.text}"
    tok_g = r_hop2_refund.json()["access_token"]
    assert _op_scopes(decode_unverified(tok_g)) == {"tickets:refund"}

    # Hop 3 tickets-mcp-server requests tickets:refund ONLY for tickets-api
    r_hop3_refund = token_exchange(
        spike_cfg,
        c["tickets_mcp_server"],
        spike_secrets[c["tickets_mcp_server"]],
        tok_g,
        c["tickets_api"],
        f"aud-{c['tickets_api']} tickets:refund",
    )
    assert r_hop3_refund.status_code == 200, f"Hop 3 refund failed: {r_hop3_refund.text}"
    assert _op_scopes(decode_unverified(r_hop3_refund.json()["access_token"])) == {"tickets:refund"}


def test_customer_cannot_upscope_roles_or_privileged_scopes(
    spike_cfg: dict[str, Any], spike_secrets: dict[str, str]
) -> None:
    c = spike_cfg["clients"]
    pw = spike_secrets["user_password"]
    alice_tok = headless_pkce_login(spike_cfg, spike_secrets[c["web_app"]], "alice", pw)["access_token"]

    r_up = token_exchange(
        spike_cfg,
        c["web_app"],
        spike_secrets[c["web_app"]],
        alice_tok,
        c["tickets_api"],
        f"aud-{c['tickets_api']} tickets:read_own tickets:refund tickets:delete tickets:read_all hitl:decide",
    )
    print(f"\n[Spike0A] Alice requesting privileged scopes -> status={r_up.status_code}, body={r_up.text[:300]}")
    assert r_up.status_code == 200, f"Expected 200 with omitted scopes, got {r_up.status_code}: {r_up.text}"
    claims = decode_unverified(r_up.json()["access_token"])
    granted = _op_scopes(claims)
    assert claims.get("realm_access", {}).get("roles", []) == ["customer"]
    assert granted == {"tickets:read_own"}


def test_support_agent_cannot_upscope_refund_downstream(
    spike_cfg: dict[str, Any], spike_secrets: dict[str, str]
) -> None:
    c = spike_cfg["clients"]
    pw = spike_secrets["user_password"]
    diana_tok = headless_pkce_login(spike_cfg, spike_secrets[c["web_app"]], "diana", pw)["access_token"]
    handoff = token_exchange(
        spike_cfg,
        c["web_app"],
        spike_secrets[c["web_app"]],
        diana_tok,
        c["ai_agent"],
        f"aud-{c['ai_agent']} tickets:read_own tickets:create tickets:read_all tickets:triage",
        REFRESH_TOKEN_TYPE,
    ).json()["access_token"]
    tok_a = token_exchange(
        spike_cfg,
        c["ai_agent"],
        spike_secrets[c["ai_agent"]],
        handoff,
        c["mcp_gateway"],
        f"aud-{c['mcp_gateway']} tickets:read_own tickets:create tickets:read_all tickets:triage",
        REFRESH_TOKEN_TYPE,
    ).json()["access_token"]

    r_hop2 = token_exchange(
        spike_cfg,
        c["mcp_gateway"],
        spike_secrets[c["mcp_gateway"]],
        tok_a,
        c["tickets_mcp_server"],
        f"aud-{c['tickets_mcp_server']} tickets:read_all tickets:refund",
        REFRESH_TOKEN_TYPE,
    )
    assert r_hop2.status_code == 200
    tok_g = r_hop2.json()["access_token"]
    assert _op_scopes(decode_unverified(tok_g)) == {"tickets:read_all"}

    r_hop3 = token_exchange(
        spike_cfg,
        c["tickets_mcp_server"],
        spike_secrets[c["tickets_mcp_server"]],
        tok_g,
        c["tickets_api"],
        f"aud-{c['tickets_api']} tickets:read_all tickets:refund",
    )
    assert r_hop3.status_code == 200
    assert _op_scopes(decode_unverified(r_hop3.json()["access_token"])) == {"tickets:read_all"}


def test_mailpit_self_registration_and_verification(
    spike_cfg: dict[str, Any], spike_secrets: dict[str, str], kc_admin: KeycloakAdminClient
) -> None:
    base = spike_cfg["keycloak_front_url"]
    realm = spike_cfg["realm"]
    client_id = spike_cfg["clients"]["web_app"]
    redirect_uri = spike_cfg["web_app_redirect_uri"]
    mailpit = spike_cfg["mailpit_api_url"]
    timeouts = spike_cfg["timeouts"]
    http_to = timeouts["http_seconds"]
    mp_to = timeouts["mailpit_http_seconds"]
    poll_attempts = timeouts["mailpit_poll_attempts"]
    poll_interval = timeouts["mailpit_poll_interval_seconds"]

    new_email = f"spike.{secrets.token_hex(4)}@support.local"
    pw = spike_secrets["user_password"]

    try:
        with httpx.Client(timeout=http_to, follow_redirects=False) as client:
            auth_r, jar, _, _ = start_authorize(client, spike_cfg, scope="openid aud-web-app")
            soup = BeautifulSoup(auth_r.text, "html.parser")
            reg_link = soup.find("a", href=lambda h: h and "registration" in h)
            assert reg_link is not None, "Registration link missing on login page"
            reg_url = reg_link["href"]
            if reg_url.startswith("/"):
                reg_url = base + reg_url

            reg_page = client.get(reg_url, headers=cookie_header(jar))
            merge_kc_cookies(jar, reg_page)
            reg_soup = BeautifulSoup(reg_page.text, "html.parser")
            reg_form = reg_soup.find("form", id="kc-register-form")
            assert reg_form is not None
            submit_r = client.post(
                reg_form["action"],
                headers=cookie_header(jar),
                data={
                    "firstName": "New",
                    "lastName": "User",
                    "email": new_email,
                    "username": new_email,
                    "password": pw,
                    "password-confirm": pw,
                },
            )
            merge_kc_cookies(jar, submit_r)
            assert submit_r.status_code in (200, 302), (
                f"Unexpected reg submit {submit_r.status_code}: {submit_r.text[:300]}"
            )
            if submit_r.status_code == 302:
                req_act = client.get(submit_r.headers["location"], headers=cookie_header(jar))
                merge_kc_cookies(jar, req_act)
                assert req_act.status_code == 200

            # Before verification: login MUST be blocked (must not redirect with an auth code)
            pre_verify_resp, _, _ = headless_pkce_attempt_login(spike_cfg, new_email, pw)
            pre_loc = pre_verify_resp.headers.get("location", "")
            assert "code=" not in pre_loc, (
                f"Unverified user {new_email} was issued an auth code before email verification!"
            )

            # Poll Mailpit for verification email
            verify_link = None
            for _ in range(poll_attempts):
                msgs = httpx.get(f"{mailpit}/messages", timeout=mp_to).json().get("messages", [])
                for m in msgs:
                    if any(new_email in (t.get("Address") or "") for t in m.get("To", [])):
                        detail = httpx.get(f"{mailpit}/message/{m['ID']}", timeout=mp_to).json()
                        html_or_text = detail.get("HTML") or detail.get("Text") or ""
                        msoup = BeautifulSoup(html_or_text, "html.parser")
                        a = msoup.find("a", href=lambda h: h and "action-token" in h)
                        if a:
                            verify_link = a["href"]
                            break
                if verify_link:
                    break
                time.sleep(poll_interval)
            assert verify_link is not None, f"Verification email not received in Mailpit for {new_email}"
            vr = client.get(verify_link, headers=cookie_header(jar), follow_redirects=False)
            if vr.status_code in (302, 303) and vr.headers.get("location", "").startswith(base):
                vr = client.get(vr.headers["location"], headers=cookie_header(jar), follow_redirects=False)
            assert vr.status_code in (200, 302, 303), f"Verification click failed: {vr.status_code} {vr.text[:250]}"

        # After verification: login must succeed with email_verified=True and Customer role only
        tok = headless_pkce_login(spike_cfg, spike_secrets[client_id], new_email, pw)
        claims = decode_unverified(tok["access_token"])
        roles = claims.get("realm_access", {}).get("roles", [])
        assert claims.get("email_verified") is True
        assert "customer" in roles, f"Expected customer default role, got {roles}"
        assert "support_manager" not in roles
        assert "support_agent" not in roles
    finally:
        uid = kc_admin.find_user_id(new_email)
        if uid:
            kc_admin.delete_user(uid)
        kc_admin.clear_mailpit_for_recipient(new_email)


def test_exchange_latency_measurement(
    spike_cfg: dict[str, Any], spike_secrets: dict[str, str]
) -> None:
    c = spike_cfg["clients"]
    samples = int(spike_cfg["latency_samples"])
    user_tok = headless_pkce_login(
        spike_cfg, spike_secrets[c["web_app"]], "bob", spike_secrets["user_password"]
    )["access_token"]
    handoff = token_exchange(
        spike_cfg,
        c["web_app"],
        spike_secrets[c["web_app"]],
        user_tok,
        c["ai_agent"],
        f"aud-{c['ai_agent']} tickets:read_own tickets:create tickets:read_all tickets:triage",
        REFRESH_TOKEN_TYPE,
    ).json()["access_token"]

    latencies_ms: list[float] = []
    scope_str = f"aud-{c['mcp_gateway']} tickets:read_own tickets:create tickets:read_all tickets:triage"
    with httpx.Client(timeout=spike_cfg["timeouts"]["http_seconds"]) as pooled:
        for _ in range(samples):
            t0 = time.perf_counter()
            r = token_exchange(
                spike_cfg,
                c["ai_agent"],
                spike_secrets[c["ai_agent"]],
                handoff,
                c["mcp_gateway"],
                scope_str,
                requested_token_type=REFRESH_TOKEN_TYPE,
                client=pooled,
            )
            assert r.status_code == 200
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
    latencies_ms.sort()
    p50 = statistics.median(latencies_ms)
    p95 = latencies_ms[int(0.95 * len(latencies_ms)) - 1]
    print(
        f"\n[Spike0A] Keycloak V2 production-shape Token Exchange ({samples} calls, REFRESH_TOKEN_TYPE): "
        f"p50={p50:.1f}ms, p95={p95:.1f}ms"
    )
    assert p95 < spike_cfg["latency_budget_ms"]["keycloak_exchange_p95_max"]
