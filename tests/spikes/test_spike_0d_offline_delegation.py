"""Spike 0D (Milestone D, T-16a): Keycloak 26.2.5 offline delegation for unattended agent runs.

Answers, against a live Keycloak, the questions DESIGN §10 leaves open:
  D1  Can web-bff mint an offline grant by token exchange (no extra consent)?
  D2  Does a consented auth-code login of a dedicated `agent-scheduler` client yield an
      offline token, and is it refused for roles without `offline_access` (customers)?
  D3  Does the offline token keep working after every online session is logged out, and do
      the 3 downstream exchange hops (SAME_SESSION) work from it; which `sid` does it carry?
  D4  Is the unattended privilege ceiling enforced by the IdP for the scheduler client?
  D5  Is a role downgrade reflected on the next offline refresh?
  D6  Does disabling the user stop the offline refresh?
  D7  Do RFC 7009 revocation and consent deletion kill the grant; what happens to tokens
      already minted?
  D8  Offline lifetime bounds and refresh + hop-1 latency.
Every observation is printed with the `[Spike0D]` prefix for tests/spikes/RESULTS.md.
"""

from __future__ import annotations

import statistics
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs, urljoin, urlparse

import httpx
import pytest
from bs4 import BeautifulSoup

from src.shared.oidc_pkce import cookie_header, extract_kc_login_action, merge_kc_cookies
from tests.support.oidc_harness import (
    REFRESH_TOKEN_TYPE,
    KeycloakAdminClient,
    decode_unverified,
    headless_pkce_login,
    start_authorize,
    token_exchange,
)

OIDC_BASELINE_SCOPES = {"openid", "email", "profile", "offline_access"}


def _op_scopes(claims: dict[str, Any]) -> set[str]:
    return set(claims.get("scope", "").split()) - OIDC_BASELINE_SCOPES


def _sched(cfg: dict[str, Any]) -> str:
    return cfg["delegation"]["client_id"]


def _token_url(cfg: dict[str, Any]) -> str:
    return f"{cfg['keycloak_front_url']}/realms/{cfg['realm']}/protocol/openid-connect/token"


def _admin(cfg: dict[str, Any], kc: KeycloakAdminClient, method: str, path: str, **kw: Any) -> httpx.Response:
    url = f"{cfg['keycloak_front_url']}/admin/realms/{cfg['realm']}{path}"
    return httpx.request(method, url, headers=kc._headers(), timeout=cfg["timeouts"]["http_seconds"], **kw)  # noqa: SLF001


def _scheduler_scope(cfg: dict[str, Any]) -> str:
    deleg = cfg["delegation"]
    aud_gw = f"aud-{cfg['clients']['mcp_gateway']}"
    return " ".join(["openid", deleg["offline_scope"], aud_gw, *deleg["unattended_scopes"]])


def scheduler_consent_login(
    cfg: dict[str, Any], sec: dict[str, str], username: str, scope: str
) -> httpx.Response:
    """Auth code + PKCE for `agent-scheduler`, accepting the consent screen. Returns the token response."""
    cid = cfg["delegation"]["client_id"]
    with httpx.Client(timeout=cfg["timeouts"]["http_seconds"], follow_redirects=False) as client:
        auth_resp, jar, verifier, state = start_authorize(client, cfg, scope=scope, client_id=cid)
        assert auth_resp.status_code == 200, auth_resp.text[:300]
        resp = client.post(
            extract_kc_login_action(auth_resp.text),
            data={"username": username, "password": sec["user_password"]},
            headers=cookie_header(jar),
        )
        merge_kc_cookies(jar, resp)
        consent_seen = False
        if resp.status_code in (302, 303) and "execution=OAUTH_GRANT" in resp.headers["location"]:
            resp = client.get(resp.headers["location"], headers=cookie_header(jar))
            merge_kc_cookies(jar, resp)
        if resp.status_code == 200:
            soup = BeautifulSoup(resp.text, "html.parser")
            form = next((f for f in soup.find_all("form") if f.find(attrs={"name": "accept"})), None)
            assert form is not None, f"Expected consent form, got: {resp.text[:400]}"
            consent_seen = True
            fields = {
                i["name"]: i.get("value", "")
                for i in form.find_all("input")
                if i.get("name") and i.get("type") == "hidden"
            }
            fields["accept"] = "Yes"
            resp = client.post(
                urljoin(str(resp.url), form["action"]), data=fields, headers=cookie_header(jar)
            )
        assert resp.status_code in (302, 303), f"Login/consent did not redirect: {resp.status_code} {resp.text[:300]}"
        qs = parse_qs(urlparse(resp.headers["location"]).query)
        if "code" not in qs:
            return httpx.Response(400, json={"error": qs.get("error", ["?"])[0], "consent_seen": consent_seen})
        assert qs["state"][0] == state
        tok = client.post(
            _token_url(cfg),
            data={
                "grant_type": "authorization_code",
                "client_id": cid,
                "client_secret": sec[cid],
                "code": qs["code"][0],
                "redirect_uri": cfg["web_app_redirect_uri"],
                "code_verifier": verifier,
            },
        )
        print(f"\n[Spike0D] consent screen shown for {username}: {consent_seen}")
        return tok


def refresh(
    cfg: dict[str, Any], sec: dict[str, str], refresh_token: str, scope: str | None = None,
    client: httpx.Client | None = None,
) -> httpx.Response:
    cid = cfg["delegation"]["client_id"]
    data = {
        "grant_type": "refresh_token",
        "client_id": cid,
        "client_secret": sec[cid],
        "refresh_token": refresh_token,
    }
    if scope:
        data["scope"] = scope
    if client is not None:
        return client.post(_token_url(cfg), data=data)
    return httpx.post(_token_url(cfg), data=data, timeout=cfg["timeouts"]["http_seconds"])


def hop1(
    cfg: dict[str, Any], sec: dict[str, str], scheduler_access: str, scope: str,
    client: httpx.Client | None = None,
) -> httpx.Response:
    c = cfg["clients"]
    return token_exchange(
        cfg, _sched(cfg), sec[_sched(cfg)], scheduler_access,
        c["mcp_gateway"], f"aud-{c['mcp_gateway']} {scope}", client=client,
    )


@pytest.fixture()
def staff_grant(
    spike_cfg: dict[str, Any], spike_secrets: dict[str, str], kc_admin: KeycloakAdminClient,
    ephemeral_user: Callable[[str, str | None], str],
) -> Callable[[str], tuple[str, str, dict[str, Any]]]:
    """Create a user with `role` and return (username, user_id, offline token response)."""

    def _make(role: str) -> tuple[str, str, dict[str, Any]]:
        uname = ephemeral_user("deleg", role)
        uid = kc_admin.find_user_id(uname)
        assert uid is not None
        tok = scheduler_consent_login(spike_cfg, spike_secrets, uname, _scheduler_scope(spike_cfg))
        assert tok.status_code == 200, f"Offline grant failed: {tok.status_code} {tok.text}"
        return uname, uid, tok.json()

    return _make


def test_d1_web_app_exchange_cannot_mint_offline_grant(
    spike_cfg: dict[str, Any], spike_secrets: dict[str, str]
) -> None:
    c = spike_cfg["clients"]
    user_tok = headless_pkce_login(spike_cfg, spike_secrets[c["web_app"]], "bob", spike_secrets["user_password"])["access_token"]
    r = token_exchange(
        spike_cfg, c["web_app"], spike_secrets[c["web_app"]], user_tok, _sched(spike_cfg),
        f"aud-{_sched(spike_cfg)} offline_access", REFRESH_TOKEN_TYPE,
    )
    body = r.json()
    rt_typ = decode_unverified(body["refresh_token"]).get("typ") if r.status_code == 200 and "refresh_token" in body else None
    print(f"\n[Spike0D] D1 web-app exchange for offline grant -> status={r.status_code} refresh_typ={rt_typ} body={ {k: body.get(k) for k in ('error', 'error_description')} }")
    assert rt_typ != "Offline", "Token exchange must not be able to mint an offline grant without consent"


def test_d2_consented_offline_grant_staff_only(
    spike_cfg: dict[str, Any], spike_secrets: dict[str, str], kc_admin: KeycloakAdminClient,
    staff_grant: Callable[[str], tuple[str, str, dict[str, Any]]],
    ephemeral_user: Callable[[str, str | None], str],
) -> None:
    _, uid, tok = staff_grant("support_agent")
    rt = decode_unverified(tok["refresh_token"])
    at = decode_unverified(tok["access_token"])
    aud = at["aud"] if isinstance(at["aud"], list) else [at["aud"]]
    print(f"\n[Spike0D] D2 staff refresh typ={rt.get('typ')} at.azp={at['azp']} at.aud={aud} at.scope={at.get('scope')} at.sid={at.get('sid')}")
    assert rt.get("typ") == "Offline"
    assert at["azp"] == _sched(spike_cfg)
    assert _sched(spike_cfg) in aud
    assert _op_scopes(at) == set(spike_cfg["delegation"]["unattended_scopes"])
    consents = _admin(spike_cfg, kc_admin, "GET", f"/users/{uid}/consents").json()
    print(f"[Spike0D] D2 recorded consents: {[(x.get('clientId'), x.get('grantedClientScopes')) for x in consents]}")
    assert any(x.get("clientId") == _sched(spike_cfg) for x in consents)

    cust = ephemeral_user("deleg_cust", "customer")
    r = scheduler_consent_login(spike_cfg, spike_secrets, cust, _scheduler_scope(spike_cfg))
    cust_typ = decode_unverified(r.json()["refresh_token"]).get("typ") if r.status_code == 200 else None
    print(f"[Spike0D] D2 customer offline attempt -> status={r.status_code} refresh_typ={cust_typ} body={r.text[:200]}")
    assert cust_typ != "Offline", "Customers must not obtain an offline grant"


def test_d3_offline_survives_logout_and_full_chain(
    spike_cfg: dict[str, Any], spike_secrets: dict[str, str], kc_admin: KeycloakAdminClient,
    staff_grant: Callable[[str], tuple[str, str, dict[str, Any]]],
) -> None:
    c = spike_cfg["clients"]
    _, uid, tok = staff_grant("support_agent")
    online_sid = decode_unverified(tok["access_token"]).get("sid")
    online_ids = {s["id"] for s in kc_admin.get_user_sessions(uid)}
    for sess_id in online_ids:  # the browser session ends (expiry / sign-out); the grant must survive
        assert _admin(spike_cfg, kc_admin, "DELETE", f"/sessions/{sess_id}").status_code == 204
    assert kc_admin.get_user_sessions(uid) == []

    r = refresh(spike_cfg, spike_secrets, tok["refresh_token"])
    assert r.status_code == 200, f"Offline refresh after logout failed: {r.text}"
    at = decode_unverified(r.json()["access_token"])
    print(f"\n[Spike0D] D3 online_sid={online_sid} online_session_ids={online_ids} offline_sid={at.get('sid')} roles={at.get('realm_access')}")

    r1 = hop1(spike_cfg, spike_secrets, r.json()["access_token"], "tickets:read_all")
    assert r1.status_code == 200, f"Hop 1 from offline-derived token failed: {r1.text}"
    tok_a = r1.json()["access_token"]
    r2 = token_exchange(spike_cfg, c["mcp_gateway"], spike_secrets[c["mcp_gateway"]], tok_a,
                        c["tickets_mcp_server"], f"aud-{c['tickets_mcp_server']} tickets:read_all")
    r2_rt = token_exchange(spike_cfg, c["mcp_gateway"], spike_secrets[c["mcp_gateway"]], tok_a,
                           c["tickets_mcp_server"], f"aud-{c['tickets_mcp_server']} tickets:read_all", REFRESH_TOKEN_TYPE)
    print(f"[Spike0D] D3 hop2 with requested_token_type=refresh_token from offline session -> {r2_rt.status_code} {r2_rt.text[:140]}")
    assert r2.status_code == 200, f"Hop 2 failed: {r2.text}"
    r3 = token_exchange(spike_cfg, c["tickets_mcp_server"], spike_secrets[c["tickets_mcp_server"]], r2.json()["access_token"],
                        c["tickets_api"], f"aud-{c['tickets_api']} tickets:read_all")
    assert r3.status_code == 200, f"Hop 3 failed: {r3.text}"
    chain = [decode_unverified(t) for t in (tok_a, r2.json()["access_token"], r3.json()["access_token"])]
    print("[Spike0D] D3 chain (azp, aud, scope, sid): " + str([(x["azp"], x["aud"], x.get("scope"), x.get("sid")) for x in chain]))
    assert [x["azp"] for x in chain] == [_sched(spike_cfg), c["mcp_gateway"], c["tickets_mcp_server"]]
    assert len({x.get("sid") for x in chain} | {at.get("sid")}) == 1, "sid must stay identical across the offline chain"


def test_d4_idp_enforces_unattended_ceiling(
    spike_cfg: dict[str, Any], spike_secrets: dict[str, str],
    staff_grant: Callable[[str], tuple[str, str, dict[str, Any]]],
) -> None:
    c = spike_cfg["clients"]
    _, _, tok = staff_grant("support_manager")
    for forbidden in ("tickets:create", "tickets:refund", "tickets:delete"):
        r_ref = refresh(spike_cfg, spike_secrets, tok["refresh_token"], scope=f"openid {forbidden}")
        ref_scopes = _op_scopes(decode_unverified(r_ref.json()["access_token"])) if r_ref.status_code == 200 else set()
        r_ex = hop1(spike_cfg, spike_secrets, tok["access_token"], forbidden)
        print(f"\n[Spike0D] D4 {forbidden}: refresh status={r_ref.status_code} scopes={ref_scopes} | hop1 status={r_ex.status_code} {r_ex.text[:120]}")
        assert forbidden not in ref_scopes
        assert r_ex.status_code == 400 and r_ex.json().get("error") == "invalid_scope"

    tok_a = hop1(spike_cfg, spike_secrets, tok["access_token"], "tickets:read_all").json()["access_token"]
    r_up = token_exchange(spike_cfg, c["mcp_gateway"], spike_secrets[c["mcp_gateway"]], tok_a,
                          c["tickets_mcp_server"], f"aud-{c['tickets_mcp_server']} tickets:refund")
    print(f"[Spike0D] D4 mcp-gateway Hop-2 refund step-up from unattended Token_A -> {r_up.status_code} "
          f"(IdP does not stop it: the gateway's HITL + unattended rule must)")


def test_d5_role_downgrade_reflected_on_refresh(
    spike_cfg: dict[str, Any], spike_secrets: dict[str, str], kc_admin: KeycloakAdminClient,
    staff_grant: Callable[[str], tuple[str, str, dict[str, Any]]],
) -> None:
    _, uid, tok = staff_grant("support_agent")
    role = _admin(spike_cfg, kc_admin, "GET", "/roles/support_agent").json()
    cust = _admin(spike_cfg, kc_admin, "GET", "/roles/customer").json()
    assert _admin(spike_cfg, kc_admin, "DELETE", f"/users/{uid}/role-mappings/realm", json=[role]).status_code == 204
    assert _admin(spike_cfg, kc_admin, "POST", f"/users/{uid}/role-mappings/realm", json=[cust]).status_code == 204
    r = refresh(spike_cfg, spike_secrets, tok["refresh_token"])
    detail = (r.status_code, r.json().get("error"), r.json().get("error_description"))
    scopes = _op_scopes(decode_unverified(r.json()["access_token"])) if r.status_code == 200 else set()
    roles = decode_unverified(r.json()["access_token"]).get("realm_access") if r.status_code == 200 else None
    print(f"\n[Spike0D] D5 after downgrade: refresh={detail} scopes={scopes} roles={roles}")
    assert not ({"tickets:read_all", "tickets:triage"} & scopes)


def test_d6_disabled_user_cannot_refresh(
    spike_cfg: dict[str, Any], spike_secrets: dict[str, str], kc_admin: KeycloakAdminClient,
    staff_grant: Callable[[str], tuple[str, str, dict[str, Any]]],
) -> None:
    _, uid, tok = staff_grant("support_agent")
    rep = _admin(spike_cfg, kc_admin, "GET", f"/users/{uid}").json()
    rep["enabled"] = False
    assert _admin(spike_cfg, kc_admin, "PUT", f"/users/{uid}", json=rep).status_code == 204
    r = refresh(spike_cfg, spike_secrets, tok["refresh_token"])
    print(f"\n[Spike0D] D6 disabled user refresh -> {r.status_code} {r.text[:160]}")
    assert r.status_code == 400

    _, uid2, tok2 = staff_grant("support_agent")
    assert _admin(spike_cfg, kc_admin, "POST", f"/users/{uid2}/logout").status_code == 204
    r2 = refresh(spike_cfg, spike_secrets, tok2["refresh_token"])
    print(f"[Spike0D] D6 admin 'sign out user everywhere' -> offline refresh {r2.status_code} {r2.text[:160]}")
    assert r2.status_code == 400


def test_d7_revocation_kills_grant_but_not_minted_tokens(
    spike_cfg: dict[str, Any], spike_secrets: dict[str, str], kc_admin: KeycloakAdminClient,
    staff_grant: Callable[[str], tuple[str, str, dict[str, Any]]],
) -> None:
    c = spike_cfg["clients"]
    cid = _sched(spike_cfg)
    _, _, tok = staff_grant("support_agent")
    tok_a = hop1(spike_cfg, spike_secrets, tok["access_token"], "tickets:read_all").json()["access_token"]
    rv = httpx.post(
        f"{spike_cfg['keycloak_front_url']}/realms/{spike_cfg['realm']}/protocol/openid-connect/revoke",
        data={"client_id": cid, "client_secret": spike_secrets[cid], "token": tok["refresh_token"], "token_type_hint": "refresh_token"},
        timeout=spike_cfg["timeouts"]["http_seconds"],
    )
    r = refresh(spike_cfg, spike_secrets, tok["refresh_token"])
    r_ex = hop1(spike_cfg, spike_secrets, tok["access_token"], "tickets:read_all")
    intro = httpx.post(
        f"{spike_cfg['keycloak_front_url']}/realms/{spike_cfg['realm']}/protocol/openid-connect/token/introspect",
        data={"client_id": c["mcp_gateway"], "client_secret": spike_secrets[c["mcp_gateway"]], "token": tok_a},
        timeout=spike_cfg["timeouts"]["http_seconds"],
    )
    print(f"\n[Spike0D] D7 RFC7009 revoke -> {rv.status_code}; refresh after -> {r.status_code}; "
          f"hop1 with pre-revocation access token -> {r_ex.status_code}; introspect minted Token_A active={intro.json().get('active')}")
    assert rv.status_code == 200
    assert r.status_code == 400

    _, uid2, tok2 = staff_grant("support_agent")
    d = _admin(spike_cfg, kc_admin, "DELETE", f"/users/{uid2}/consents/{cid}")
    r2 = refresh(spike_cfg, spike_secrets, tok2["refresh_token"])
    print(f"[Spike0D] D7 admin consent delete -> {d.status_code}; refresh after -> {r2.status_code}")
    assert r2.status_code == 400


def test_d8_offline_lifetime_and_latency(
    spike_cfg: dict[str, Any], spike_secrets: dict[str, str],
    staff_grant: Callable[[str], tuple[str, str, dict[str, Any]]],
) -> None:
    deleg = spike_cfg["delegation"]
    _, _, tok = staff_grant("support_agent")
    rt = decode_unverified(tok["refresh_token"])
    print(f"\n[Spike0D] D8 offline refresh token exp-iat={rt.get('exp', 0) - rt.get('iat', 0) if rt.get('exp') else 'none'} "
          f"(configured max={deleg['offline_session_max_lifespan_seconds']})")
    samples: list[float] = []
    current = tok["refresh_token"]
    # Measure over IPv4 loopback: Windows resolves `localhost` to ::1 first, which adds ~2s reconnect stalls.
    spike_cfg = {**spike_cfg, "keycloak_front_url": spike_cfg["keycloak_front_url"].replace("localhost", "127.0.0.1")}
    with httpx.Client(timeout=spike_cfg["timeouts"]["http_seconds"]) as pooled:  # steady-state: pooled keep-alive
        for _ in range(deleg["latency_samples"]):
            t0 = time.perf_counter()
            r = refresh(spike_cfg, spike_secrets, current, client=pooled)
            assert r.status_code == 200, r.text
            current = r.json().get("refresh_token", current)
            assert hop1(spike_cfg, spike_secrets, r.json()["access_token"], "tickets:read_all", client=pooled).status_code == 200
            samples.append((time.perf_counter() - t0) * 1000)
    p50 = statistics.median(samples)
    p95 = statistics.quantiles(samples, n=20)[18]
    print(f"[Spike0D] D8 refresh+hop1 latency p50={p50:.1f}ms p95={p95:.1f}ms")
    assert p95 <= deleg["latency_budget_ms"]["refresh_plus_hop1_p95_max"]
