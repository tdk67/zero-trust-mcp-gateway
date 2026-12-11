"""Spike 0B: Empirical verification of Apache APISIX 3.11.x Standalone OIDC, Lua sub:azp & limit-count."""

from __future__ import annotations

import base64
import json
import secrets
import statistics
import time
from collections.abc import Callable
from typing import Any

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from tests.support.oidc_harness import (
    KeycloakAdminClient,
    decode_unverified,
    headless_pkce_login,
    mint_chain,
    token_exchange,
)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _create_spike_short_ttl_client(
    kc_admin: KeycloakAdminClient,
    client_id: str,
    secret: str,
    ttl_seconds: int,
    optional_scopes: list[str],
) -> str:
    """Spike-only helper to create an ephemeral short-TTL client in the frozen spike realm."""
    headers = kc_admin._headers()
    base = kc_admin.base
    realm = kc_admin.realm
    timeout = kc_admin.timeout
    payload = {
        "clientId": client_id,
        "enabled": True,
        "publicClient": False,
        "clientAuthenticatorType": "client-secret",
        "secret": secret,
        "standardFlowEnabled": True,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False,
        "fullScopeAllowed": False,
        "redirectUris": [kc_admin.settings.web_app_redirect_uri],
        "attributes": {
            "access.token.lifespan": str(ttl_seconds),
            "pkce.code.challenge.method": "S256",
            "standard.token.exchange.enabled": "true",
            "standard.token.exchange.enableRefreshRequestedTokenType": "SAME_SESSION",
        },
        "protocolMappers": [
            {
                "name": f"aud-self-{client_id}",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-audience-mapper",
                "config": {
                    "included.client.audience": client_id,
                    "id.token.claim": "false",
                    "access.token.claim": "true",
                },
            }
        ],
    }
    cr = httpx.post(f"{base}/admin/realms/{realm}/clients", headers=headers, json=payload, timeout=timeout)
    assert cr.status_code == 201, f"Failed creating short-ttl client: {cr.status_code} {cr.text}"
    clients_r = httpx.get(
        f"{base}/admin/realms/{realm}/clients",
        headers=headers,
        params={"clientId": client_id},
        timeout=timeout,
    )
    clients_r.raise_for_status()
    client_uuid = clients_r.json()[0]["id"]

    cs_resp = httpx.get(f"{base}/admin/realms/{realm}/client-scopes", headers=headers, timeout=timeout)
    cs_resp.raise_for_status()
    cs_by_name = {cs["name"]: cs["id"] for cs in cs_resp.json()}
    httpx.put(
        f"{base}/admin/realms/{realm}/clients/{client_uuid}/default-client-scopes/{cs_by_name['lab-claims']}",
        headers=headers,
        timeout=timeout,
    ).raise_for_status()
    for sc_name in optional_scopes:
        httpx.put(
            f"{base}/admin/realms/{realm}/clients/{client_uuid}/optional-client-scopes/{cs_by_name[sc_name]}",
            headers=headers,
            timeout=timeout,
        ).raise_for_status()

    all_roles = []
    for r_name in kc_admin.settings.roles:
        rr = httpx.get(f"{base}/admin/realms/{realm}/roles/{r_name}", headers=headers, timeout=timeout)
        rr.raise_for_status()
        all_roles.append(rr.json())
    httpx.post(
        f"{base}/admin/realms/{realm}/clients/{client_uuid}/scope-mappings/realm",
        headers=headers,
        json=all_roles,
        timeout=timeout,
    ).raise_for_status()
    return client_uuid


def _delete_spike_client(kc_admin: KeycloakAdminClient, client_uuid: str) -> None:
    r = httpx.delete(
        f"{kc_admin.base}/admin/realms/{kc_admin.realm}/clients/{client_uuid}",
        headers=kc_admin._headers(),
        timeout=kc_admin.timeout,
    )
    if r.status_code != 404:
        r.raise_for_status()


def test_valid_token_and_spoofed_headers_stripped(
    spike_cfg: dict[str, Any],
    spike_secrets: dict[str, str],
    ephemeral_user: Callable[[str, str | None], str],
) -> None:
    uname = ephemeral_user("sp0b_valid", "support_manager")
    toks = mint_chain(spike_cfg, spike_secrets, uname, op_scope="tickets:read_all")
    claims_b = decode_unverified(toks["tok_b"])
    url = f"{spike_cfg['apisix_url']}/api/v1/tickets"
    timeout = spike_cfg["timeouts"]["http_seconds"]

    r = httpx.get(
        url,
        headers={
            "Authorization": f"Bearer {toks['tok_b']}",
            "X-Verified-Sub": "forged-admin-sub",
            "X-Verified-Azp": "web-app",
            "X-RateLimit-Key": "forged:key",
        },
        timeout=timeout,
    )
    assert r.status_code == 200
    assert f"X-Verified-Sub: {claims_b['sub']}" in r.text
    assert f"X-Verified-Azp: {claims_b['azp']}" in r.text
    assert "forged-admin-sub" not in r.text
    assert "X-Access-Token" not in r.text


def test_wrong_audience_missing_scope_and_unauthenticated(
    spike_cfg: dict[str, Any],
    spike_secrets: dict[str, str],
    ephemeral_user: Callable[[str, str | None], str],
) -> None:
    uname = ephemeral_user("sp0b_neg", "support_manager")
    toks = mint_chain(spike_cfg, spike_secrets, uname, op_scope="tickets:read_all")
    read_url = f"{spike_cfg['apisix_url']}/api/v1/tickets"
    del_url = f"{spike_cfg['apisix_url']}/api/v1/tickets/delete-test"
    timeout = spike_cfg["timeouts"]["http_seconds"]

    r_no_auth = httpx.get(read_url, timeout=timeout)
    assert r_no_auth.status_code == 401

    r_wrong_aud = httpx.get(
        read_url, headers={"Authorization": f"Bearer {toks['tok_a']}"}, timeout=timeout
    )
    assert r_wrong_aud.status_code == 403
    assert r_wrong_aud.json().get("error_code") == "AUDIENCE_MISMATCH"

    r_no_scope = httpx.delete(
        del_url, headers={"Authorization": f"Bearer {toks['tok_b']}"}, timeout=timeout
    )
    assert r_no_scope.status_code == 403


def test_apisix_rejects_forged_tampered_and_expired_jwts(
    spike_cfg: dict[str, Any],
    spike_secrets: dict[str, str],
    ephemeral_user: Callable[[str, str | None], str],
    kc_admin: KeycloakAdminClient,
) -> None:
    uname = ephemeral_user("sp0b_jwt", "support_manager")
    toks = mint_chain(spike_cfg, spike_secrets, uname, op_scope="tickets:read_all")
    valid_tok = toks["tok_b"]
    url = f"{spike_cfg['apisix_url']}/api/v1/tickets"
    timeout = spike_cfg["timeouts"]["http_seconds"]

    # 1. Tampered payload with original signature
    hdr_b64, pay_b64, sig_b64 = valid_tok.split(".")
    pad = "=" * ((4 - len(pay_b64) % 4) % 4)
    pay_obj = json.loads(base64.urlsafe_b64decode(pay_b64 + pad))
    pay_obj["sub"] = "tampered-sub-id"
    tampered_pay_b64 = _b64url_encode(json.dumps(pay_obj, separators=(",", ":")).encode("utf-8"))
    tampered_jwt = f"{hdr_b64}.{tampered_pay_b64}.{sig_b64}"
    r_tampered = httpx.get(url, headers={"Authorization": f"Bearer {tampered_jwt}"}, timeout=timeout)
    assert r_tampered.status_code == 401, f"Tampered JWT got {r_tampered.status_code}: {r_tampered.text}"

    # 2. alg: none unsigned JWT
    none_hdr = _b64url_encode(json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8"))
    none_pay = _b64url_encode(
        json.dumps(
            {
                "iss": spike_cfg["expected_issuer"],
                "sub": "forged-sub",
                "azp": "web-app",
                "aud": spike_cfg["clients"]["tickets_api"],
                "email_verified": True,
                "scope": "openid tickets:read_all",
                "exp": int(time.time()) + 300,
            }
        ).encode("utf-8")
    )
    r_none = httpx.get(url, headers={"Authorization": f"Bearer {none_hdr}.{none_pay}."}, timeout=timeout)
    assert r_none.status_code == 401, f"alg:none JWT got {r_none.status_code}: {r_none.text}"

    # 3. Signed by foreign RSA keypair
    foreign_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    foreign_jwt = jwt.encode(
        {
            "iss": spike_cfg["expected_issuer"],
            "sub": "foreign-sub",
            "azp": "web-app",
            "aud": spike_cfg["clients"]["tickets_api"],
            "email_verified": True,
            "scope": "openid tickets:read_all",
            "iat": int(time.time()),
            "exp": int(time.time()) + 300,
        },
        foreign_priv,
        algorithm="RS256",
        headers={"kid": "foreign-key-1"},
    )
    r_foreign = httpx.get(url, headers={"Authorization": f"Bearer {foreign_jwt}"}, timeout=timeout)
    assert r_foreign.status_code == 401, f"Foreign JWT got {r_foreign.status_code}: {r_foreign.text}"

    # 4. Real expired Keycloak JWT from an ephemeral 5s-TTL client
    short_cid = f"short-ttl-{secrets.token_hex(4)}"
    short_sec = secrets.token_urlsafe(24)
    c = spike_cfg["clients"]
    short_uuid = _create_spike_short_ttl_client(
        kc_admin,
        client_id=short_cid,
        secret=short_sec,
        ttl_seconds=5,
        optional_scopes=[f"aud-{c['tickets_api']}", "tickets:read_all"],
    )
    try:
        short_user_tok = headless_pkce_login(
            spike_cfg,
            short_sec,
            uname,
            spike_secrets["user_password"],
            scope="openid",
            client_id=short_cid,
        )["access_token"]
        ex_r = token_exchange(
            spike_cfg,
            short_cid,
            short_sec,
            short_user_tok,
            c["tickets_api"],
            f"aud-{c['tickets_api']} tickets:read_all",
        )
        assert ex_r.status_code == 200, f"Short-TTL exchange failed: {ex_r.text}"
        exp_tok = ex_r.json()["access_token"]
        exp_claims = decode_unverified(exp_tok)
        assert exp_claims["exp"] - exp_claims["iat"] == 5
        wait_s = max(0.0, (exp_claims["exp"] + 2.0) - time.time())
        if wait_s > 0:
            time.sleep(wait_s)
        r_expired = httpx.get(url, headers={"Authorization": f"Bearer {exp_tok}"}, timeout=timeout)
        assert r_expired.status_code == 401, f"Expired JWT got {r_expired.status_code}: {r_expired.text}"
    finally:
        _delete_spike_client(kc_admin, short_uuid)


def test_rate_limit_isolated_by_sub_and_azp(
    spike_cfg: dict[str, Any],
    spike_secrets: dict[str, str],
    ephemeral_user: Callable[[str, str | None], str],
) -> None:
    eph_user = ephemeral_user("rl", "support_manager")
    toks = mint_chain(spike_cfg, spike_secrets, eph_user, op_scope="tickets:read_all tickets:read_own")

    read_url = f"{spike_cfg['apisix_url']}/api/v1/tickets"
    mine_url = f"{spike_cfg['apisix_url']}/api/v1/tickets/mine"
    limit = spike_cfg["apisix_rate_limit"]["count"]
    timeout = spike_cfg["timeouts"]["http_seconds"]

    # Split quota across two distinct routes sharing group="tickets-api"
    route_urls = [read_url, mine_url]
    for i in range(limit):
        target = route_urls[i % len(route_urls)]
        resp = httpx.get(target, headers={"Authorization": f"Bearer {toks['manual_api']}"}, timeout=timeout)
        assert resp.status_code == 200, f"Request {i + 1} to {target} failed: {resp.status_code}"

    # Next request to /mine must hit 429 because counter is shared across the group
    resp_429 = httpx.get(mine_url, headers={"Authorization": f"Bearer {toks['manual_api']}"}, timeout=timeout)
    assert resp_429.status_code == 429

    # Same user's agent Token_B (azp=tickets-mcp-server) MUST NOT be throttled
    resp_agent = httpx.get(read_url, headers={"Authorization": f"Bearer {toks['tok_b']}"}, timeout=timeout)
    assert resp_agent.status_code == 200


def test_apisix_steady_state_latency(
    spike_cfg: dict[str, Any],
    spike_secrets: dict[str, str],
    ephemeral_user: Callable[[str, str | None], str],
) -> None:
    uname = ephemeral_user("sp0b_lat", "support_manager")
    toks = mint_chain(spike_cfg, spike_secrets, uname, op_scope="tickets:read_all")

    probe_url = f"{spike_cfg['apisix_url']}/api/v1/latency-probe"
    direct_url = spike_cfg["whoami_direct_url"]
    samples = int(spike_cfg["latency_samples"])
    timeout = spike_cfg["timeouts"]["http_seconds"]

    with httpx.Client(timeout=timeout) as client:
        # Warmup (JWKS + TCP pools)
        for _ in range(5):
            assert client.get(probe_url, headers={"Authorization": f"Bearer {toks['tok_b']}"}).status_code == 200
            assert client.get(direct_url).status_code == 200

        direct_ms: list[float] = []
        for _ in range(samples):
            t0 = time.perf_counter()
            r = client.get(direct_url)
            assert r.status_code == 200
            direct_ms.append((time.perf_counter() - t0) * 1000.0)

        apisix_ms: list[float] = []
        for _ in range(samples):
            t0 = time.perf_counter()
            r = client.get(probe_url, headers={"Authorization": f"Bearer {toks['tok_b']}"})
            assert r.status_code == 200
            apisix_ms.append((time.perf_counter() - t0) * 1000.0)

    direct_ms.sort()
    apisix_ms.sort()
    idx_95 = int(0.95 * samples) - 1
    direct_p50, direct_p95 = statistics.median(direct_ms), direct_ms[idx_95]
    apisix_p50, apisix_p95 = statistics.median(apisix_ms), apisix_ms[idx_95]
    overhead_p95 = max(0.0, apisix_p95 - direct_p95)
    print(
        f"\n[Spike0B] {samples} samples — direct p50={direct_p50:.1f}ms p95={direct_p95:.1f}ms | "
        f"APISIX p50={apisix_p50:.1f}ms p95={apisix_p95:.1f}ms | overhead_p95={overhead_p95:.1f}ms"
    )
    assert overhead_p95 < spike_cfg["latency_budget_ms"]["apisix_p95_max"]
