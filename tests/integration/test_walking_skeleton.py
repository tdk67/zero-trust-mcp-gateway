"""T-05b-2 End-to-End 4-Hop Walking Skeleton Integration Test (via tester)."""

from __future__ import annotations

import httpx
import pytest
from bs4 import BeautifulSoup

from src.shared.config import AppConfig
from tests.support.oidc_harness import cookie_header, merge_kc_cookies

pytestmark = pytest.mark.integration


def test_alice_4hop_walking_skeleton_via_web_bff(
    app_cfg: AppConfig,
    client_secrets: dict[str, str],
) -> None:
    """Alice logs in via web-bff PKCE -> /api/chat -> ai-agent -> mcp-gateway -> tmcp -> apisix -> tickets-api."""
    bff_front = "http://localhost:3000"
    with httpx.Client(timeout=float(app_cfg.timeouts.http_seconds), follow_redirects=False) as c:
        # 1. Start BFF OIDC PKCE login
        login_init = c.get(f"{bff_front}/auth/login")
        assert login_init.status_code in (302, 303), login_init.text
        kc_auth_url = login_init.headers["location"]

        # 2. Fetch Keycloak login form (front-channel localhost:8080 via tester forwarder)
        kc_jar: dict[str, str] = {}
        auth_page = c.get(kc_auth_url)
        assert auth_page.status_code == 200, auth_page.text[:300]
        merge_kc_cookies(kc_jar, auth_page)
        soup = BeautifulSoup(auth_page.text, "html.parser")
        form = soup.find("form", id="kc-form-login")
        assert form is not None, f"Keycloak login form missing: {auth_page.text[:300]}"

        # 3. Submit Alice credentials
        kc_submit = c.post(
            form["action"],
            data={"username": "alice", "password": client_secrets["user_password"]},
            headers=cookie_header(kc_jar),
        )
        assert kc_submit.status_code in (302, 303), kc_submit.text[:300]
        callback_url = kc_submit.headers["location"]
        assert callback_url.startswith(app_cfg.oidc.web_app_redirect_uri)

        # 4. Complete BFF callback -> sets HttpOnly zt_session cookie, redirects to the UI
        cb_resp = c.get(callback_url)
        assert cb_resp.status_code == 303, cb_resp.text
        assert "zt_session" in c.cookies
        me = c.get(f"{bff_front}/api/me")
        assert me.status_code == 200, me.text
        assert me.json()["email"] == "alice@support.local"
        c.headers.update(
            {
                app_cfg.session.csrf_header_name: app_cfg.session.csrf_header_value,
                "Origin": app_cfg.session.allowed_origins[0],
            }
        )

        # 5. Execute 4-hop chat request via web-bff -> ai-agent -> mcp-gateway -> tickets-mcp-server -> apisix -> tickets-api
        chat_resp = c.post(
            f"{bff_front}/api/chat",
            json={"prompt": "List my tickets"},
            headers={"X-Correlation-Id": "corr-walking-skeleton-1"},
        )
        assert chat_resp.status_code == 200, chat_resp.text
        body = chat_resp.json()
        assert body["correlation_id"] == "corr-walking-skeleton-1"
        assert body["token_a_summary"]["aud"] == ["mcp-gateway"]
        assert body["token_a_summary"]["azp"] == "ai-agent"

        tool_calls = body["tool_calls"]
        assert len(tool_calls) >= 1
        tickets = tool_calls[0]["result"]["structuredContent"]["tickets"]
        returned_ids = {t["ticket_id"] for t in tickets}
        assert returned_ids == {"T-001", "T-003", "T-004"}
        assert "T-002" not in returned_ids
        assert "T-005" not in returned_ids
