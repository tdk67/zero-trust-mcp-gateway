"""T-13b: static UI controls, XSS hygiene and UI/BFF route consistency (FR-11, NFR-5)."""

from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import Path

from fastapi.routing import APIRoute

from src.shared.config import load_config
from src.web_bff.main import STATIC_DIR, create_app

APP_JS = (STATIC_DIR / "app.js").read_text(encoding="utf-8")
INDEX_HTML = (STATIC_DIR / "index.html").read_text(encoding="utf-8")


class _Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.ids: set[str] = set()
        self.scripts: list[dict[str, str | None]] = []
        self.inline_script_text = ""
        self.style_blocks = 0
        self.attr_violations: list[str] = []
        self.options: dict[str, list[str]] = {}
        self._in_script = False
        self._select: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = dict(attrs)
        if a.get("id"):
            self.ids.add(str(a["id"]))
        for name, _ in attrs:
            if name.startswith("on") or name == "style":
                self.attr_violations.append(f"<{tag} {name}=...>")
        if tag == "script":
            self.scripts.append(a)
            self._in_script = True
        if tag == "style":
            self.style_blocks += 1
        if tag == "select":
            self._select = str(a.get("id"))
            self.options[self._select] = []
        if tag == "option" and self._select is not None:
            self.options[self._select].append(str(a.get("value")))

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._in_script = False
        if tag == "select":
            self._select = None

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self.inline_script_text += data.strip()


def _parsed() -> _Collector:
    c = _Collector()
    c.feed(INDEX_HTML)
    return c


def test_static_files_present_and_served_from_package() -> None:
    for name in ("index.html", "app.js", "styles.css"):
        fp = STATIC_DIR / name
        assert fp.is_file() and fp.stat().st_size > 0, fp
    assert STATIC_DIR == Path(__file__).resolve().parents[2] / "src" / "web_bff" / "static"


def test_index_html_is_csp_clean() -> None:
    """script-src/style-src 'self': only external script/style, no inline handlers/styles."""
    c = _parsed()
    assert [s.get("src") for s in c.scripts] == ["/app.js"]
    assert c.inline_script_text == ""
    assert c.style_blocks == 0
    assert c.attr_violations == []
    assert '<link rel="stylesheet" href="/styles.css">' in INDEX_HTML


def test_required_controls_exist() -> None:
    """Login/registration, manual actions, chat mode toggle, HITL modal, Inspector panels."""
    c = _parsed()
    required = {
        "btn-login", "btn-register", "btn-logout",
        "btn-list-mine", "btn-list-all", "form-create", "form-triage", "form-refund", "form-delete",
        "form-chat", "chat-mode", "chat-prompt",
        "hitl-list", "hitl-dialog", "hitl-ticket", "hitl-amount", "hitl-approve", "hitl-reject",
        "hitl-agent", "hitl-expires", "hitl-expiry-badge", "hitl-distinct-note",
        "scheduler-panel", "form-grant", "grant-action", "grant-lifetime", "btn-create-grant",
        "grant-authorize-box", "grant-authorize-link", "grants-list", "btn-refresh-grants",
        "form-schedule", "schedule-grant-id", "schedule-interval", "schedule-approval-window",
        "btn-create-schedule", "schedules-list", "btn-refresh-schedules",
        "runs-list", "btn-refresh-runs",
        "correlation-filter", "claims-user", "claims-agent", "tools-list", "audit-feed",
    }
    assert required <= c.ids, sorted(required - c.ids)
    assert {"deterministic", "live_llm"} <= set(c.options["chat-mode"])
    assert {"triage_new_open_tickets", "propose_billing_refunds"} == set(c.options["grant-action"])


def test_app_js_has_no_unsafe_sinks() -> None:
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "new Function(", "document.write"):
        assert sink not in APP_JS, sink
    for storage in ("localStorage", "sessionStorage", "document.cookie"):
        assert storage not in APP_JS, f"tokens/session must not touch {storage}"
    assert "textContent" in APP_JS
    assert "Idempotency-Key" in APP_JS
    assert "crypto.randomUUID()" in APP_JS


def _bff_routes() -> set[tuple[str, str]]:
    app = create_app(cfg=load_config(profile="test"), session_secret="unused-in-test")
    routes: set[tuple[str, str]] = set()
    # FastAPI wraps include_router() results; read the original APIRouter routes.
    flat = [sub for r in app.routes for sub in getattr(getattr(r, "original_router", None), "routes", [r])]
    for r in flat:
        if isinstance(r, APIRoute):
            pattern = re.sub(r"\{[^}]+\}", "{}", r.path)
            routes.update((m, pattern) for m in r.methods)
    return routes


def test_every_ui_call_targets_an_existing_bff_route() -> None:
    """The ROUTES/NAVIGATION tables in app.js must match routes web-bff really serves."""
    table = APP_JS[APP_JS.index("const ROUTES = {") : APP_JS.index("};", APP_JS.index("const ROUTES = {"))]
    ui_routes = {(m, re.sub(r"\{[^}]+\}", "{}", p)) for m, p in re.findall(r'\["([A-Z]+)", "([^"]+)"\]', table)}
    nav = re.findall(r'(?:login|register): "([^"]+)"', APP_JS)
    served = _bff_routes()
    assert len(ui_routes) == table.count("["), "unparsed ROUTES entry"
    missing = sorted(r for r in ui_routes if r not in served)
    assert not missing, f"app.js calls routes web-bff does not serve: {missing}"
    assert nav and all(("GET", n) in served for n in nav), nav
    assert APP_JS.count("fetch(") == 1, "all requests must go through api() and ROUTES"
    for required in [
        ("GET", "/api/inspector/telemetry"),
        ("GET", "/api/hitl/pending"),
        ("POST", "/api/hitl/{}/approve"),
        ("POST", "/api/hitl/{}/reject"),
        ("POST", "/api/chat"),
        ("POST", "/api/grants"),
        ("GET", "/api/grants"),
        ("POST", "/api/grants/{}/revoke"),
        ("POST", "/api/schedules"),
        ("GET", "/api/schedules"),
        ("POST", "/api/schedules/{}/pause"),
        ("POST", "/api/schedules/{}/resume"),
        ("POST", "/api/schedules/{}/end"),
        ("POST", "/api/schedules/{}/run-now"),
        ("GET", "/api/runs"),
    ]:
        assert required in ui_routes, required


def test_scheduler_ui_hygiene_and_inspector_fields() -> None:
    """T-19b: safe URL check, expiry warning, distinct-approver note, and trigger_type telemetry."""
    css = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")
    assert "isSafeHttpUrl" in APP_JS
    assert 'parsed.protocol === "http:"' in APP_JS
    assert 'parsed.protocol === "https:"' in APP_JS
    assert "expiry-warning" in APP_JS and ".expiry-warning" in css
    assert "agent-scheduler" in APP_JS
    assert "e.trigger_type" in APP_JS
    assert "e.grant_id" in APP_JS and "e.schedule_id" in APP_JS and "e.run_id" in APP_JS
    assert 'data-scope="grants:manage"' in INDEX_HTML
