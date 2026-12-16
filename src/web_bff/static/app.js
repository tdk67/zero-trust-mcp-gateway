/*
 * Zero-Trust MCP Gateway Lab UI (FR-11).
 * Renders strictly via textContent / createElement (no HTML-string sinks, no eval) under the
 * CSP "script-src 'self'". Tokens never reach the browser: web-bff keeps them server-side
 * behind the HttpOnly session cookie; the UI only sees decoded claims.
 */
"use strict";

/* Every web-bff endpoint the UI uses (unit-tested against the real BFF routes). */
const ROUTES = {
  me: ["GET", "/api/me"],
  logout: ["POST", "/auth/logout"],
  listMine: ["GET", "/api/tickets/mine"],
  listAll: ["GET", "/api/tickets"],
  createTicket: ["POST", "/api/tickets"],
  triageTicket: ["POST", "/api/tickets/{id}/triage"],
  refundTicket: ["POST", "/api/tickets/{id}/refund"],
  deleteTicket: ["DELETE", "/api/tickets/{id}"],
  chat: ["POST", "/api/chat"],
  hitlPending: ["GET", "/api/hitl/pending"],
  hitlApprove: ["POST", "/api/hitl/{id}/approve"],
  hitlReject: ["POST", "/api/hitl/{id}/reject"],
  inspector: ["GET", "/api/inspector/telemetry"],
};
const NAVIGATION = { login: "/auth/login", register: "/auth/register" };

const state = {
  me: null,
  pollTimer: null,
  pendingApproval: null,
};

function $(id) {
  return document.getElementById(id);
}

function setText(id, text) {
  $(id).textContent = text;
}

function clear(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

function li(text, className) {
  const item = document.createElement("li");
  item.textContent = text;
  if (className) item.className = className;
  return item;
}

function newCorrelationId() {
  return "ui-" + crypto.randomUUID();
}

async function api(routeName, options) {
  const opts = options || {};
  const [method, template] = ROUTES[routeName];
  let path = template.replace("{id}", encodeURIComponent(opts.id || ""));
  if (opts.query) path += "?" + new URLSearchParams(opts.query).toString();
  const body = opts.body;
  const headers = { "X-Correlation-Id": newCorrelationId() };
  const init = { method, headers, credentials: "same-origin" };
  if (method !== "GET") {
    // Same-origin proof required by web-bff on every state-changing request.
    const csrf = state.me.csrf_header;
    headers[csrf.name] = csrf.value;
  }
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  const resp = await fetch(path, init);
  const text = await resp.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch (_err) {
      data = { message: text };
    }
  }
  return { status: resp.status, ok: resp.ok, data, correlationId: headers["X-Correlation-Id"] };
}

function errorText(res) {
  const d = res.data || {};
  const code = d.error_code || "";
  const msg = d.message || "";
  return "HTTP " + res.status + (code ? " " + code : "") + (msg ? ": " + msg : "");
}

/* ── Session ──────────────────────────────────────────────────────────── */

async function loadSession() {
  const res = await api("me");
  if (res.status === 401) {
    state.me = null;
    renderSignedOut();
    return;
  }
  if (!res.ok) {
    showGlobalError("Session check failed (" + errorText(res) + ")");
    return;
  }
  state.me = res.data;
  renderSignedIn();
}

function renderSignedOut() {
  setText("whoami", "Not signed in");
  $("btn-login").classList.remove("hidden");
  $("btn-register").classList.remove("hidden");
  $("btn-logout").classList.add("hidden");
  $("app").classList.add("hidden");
  stopPolling();
}

function renderSignedIn() {
  const me = state.me;
  setText("whoami", me.email + " (" + me.roles.join(", ") + ")");
  $("btn-login").classList.add("hidden");
  $("btn-register").classList.add("hidden");
  $("btn-logout").classList.remove("hidden");
  $("app").classList.remove("hidden");
  applyRoleGating(new Set(me.allowed_scopes));
  setText("claims-user", JSON.stringify(me, null, 2));
  startPolling(me.inspector_poll_interval_ms);
  refreshHitl();
}

function applyRoleGating(scopes) {
  document.querySelectorAll("[data-scope]").forEach((el) => {
    const allowed = scopes.has(el.dataset.scope);
    el.classList.toggle("hidden", !allowed);
  });
}

function showGlobalError(text) {
  const el = $("global-error");
  el.textContent = text;
  el.classList.remove("hidden");
}

/* ── Manual ticket actions ────────────────────────────────────────────── */

function renderTickets(tickets) {
  const list = $("tickets-list");
  clear(list);
  if (!tickets.length) {
    list.appendChild(li("No tickets."));
    return;
  }
  tickets.forEach((t) => {
    const refund = t.refund_amount_cents ? " refunded " + t.refund_amount_cents + "c" : "";
    list.appendChild(
      li(t.ticket_id + " [" + t.status + "] " + t.subject + " — " + t.owner_email + refund)
    );
  });
}

async function ticketCall(routeName, options, okMessage) {
  setText("tickets-status", "Working…");
  const res = await api(routeName, options);
  if (!res.ok) {
    setText("tickets-status", errorText(res) + " (correlation " + res.correlationId + ")");
    return null;
  }
  setText("tickets-status", okMessage + " (correlation " + res.correlationId + ")");
  return res.data;
}

async function listTickets(routeName) {
  const data = await ticketCall(routeName, {}, "Loaded");
  if (data) renderTickets(data.tickets || []);
}

function bindForms() {
  $("btn-list-mine").addEventListener("click", () => listTickets("listMine"));
  $("btn-list-all").addEventListener("click", () => listTickets("listAll"));

  $("form-create").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    await ticketCall(
      "createTicket",
      { body: { subject: $("create-subject").value, body: $("create-body").value } },
      "Created"
    );
  });

  $("form-triage").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    await ticketCall(
      "triageTicket",
      {
        id: $("triage-id").value.trim(),
        body: {
          category: $("triage-category").value,
          internal_note: $("triage-note").value,
          draft_reply: $("triage-reply").value,
        },
      },
      "Triaged"
    );
  });

  $("form-refund").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    await ticketCall(
      "refundTicket",
      {
        id: $("refund-id").value.trim(),
        body: { amount_cents: Number($("refund-amount").value), reason: $("refund-reason").value },
      },
      "Refunded"
    );
  });

  $("form-delete").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    await ticketCall("deleteTicket", { id: $("delete-id").value.trim() }, "Deleted");
  });

  $("form-chat").addEventListener("submit", sendChat);
  $("btn-login").addEventListener("click", () => window.location.assign(NAVIGATION.login));
  $("btn-register").addEventListener("click", () => window.location.assign(NAVIGATION.register));
  $("btn-logout").addEventListener("click", logout);
  $("hitl-approve").addEventListener("click", () => decideHitl("approve"));
  $("hitl-reject").addEventListener("click", () => decideHitl("reject"));
  $("hitl-cancel").addEventListener("click", () => $("hitl-dialog").close());
}

async function logout() {
  await api("logout");
  state.me = null;
  renderSignedOut();
}

/* ── Chat ─────────────────────────────────────────────────────────────── */

async function sendChat(ev) {
  ev.preventDefault();
  setText("chat-status", "Thinking…");
  setText("chat-reply", "");
  clear($("chat-tool-calls"));
  const res = await api("chat", {
    body: { prompt: $("chat-prompt").value, mode: $("chat-mode").value },
  });
  if (!res.ok) {
    setText("chat-status", errorText(res) + " (correlation " + res.correlationId + ")");
    return;
  }
  const body = res.data;
  setText("chat-status", "Mode " + body.mode + ", correlation " + body.correlation_id);
  setText("chat-reply", body.reply || "");
  $("correlation-filter").value = body.correlation_id;
  (body.tool_calls || []).forEach((call) => {
    const r = call.result || {};
    const verdict = r.isError ? "DENIED/ERROR" : "ok";
    $("chat-tool-calls").appendChild(
      li(call.tool + " " + JSON.stringify(call.arguments) + " → " + verdict + " " + summarize(r))
    );
  });
  refreshHitl();
  refreshInspector();
}

function summarize(result) {
  const sc = result.structuredContent;
  if (sc && typeof sc === "object") {
    if (sc.error_code) return sc.error_code + (sc.approval_id ? " " + sc.approval_id : "");
    if (Array.isArray(sc.tickets)) return sc.tickets.length + " ticket(s)";
    if (sc.approval_id) return "approval " + sc.approval_id;
  }
  const first = (result.content || [])[0];
  return first && first.text ? first.text.slice(0, 160) : "";
}

/* ── HITL ─────────────────────────────────────────────────────────────── */

async function refreshHitl() {
  if (!state.me || !state.me.allowed_scopes.includes("hitl:decide")) {
    setText("hitl-status", "Only support managers decide refunds.");
    clear($("hitl-list"));
    return;
  }
  const res = await api("hitlPending");
  const list = $("hitl-list");
  clear(list);
  if (!res.ok) {
    setText("hitl-status", errorText(res));
    return;
  }
  const approvals = res.data.approvals || [];
  setText("hitl-status", approvals.length + " pending");
  approvals.forEach((a) => {
    const item = li(a.approval_id + ": " + a.ticket_id + " " + a.amount_cents + "c — " + a.reason);
    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = "Review";
    btn.addEventListener("click", () => openHitlDialog(a));
    item.appendChild(document.createTextNode(" "));
    item.appendChild(btn);
    list.appendChild(item);
  });
}

function openHitlDialog(approval) {
  state.pendingApproval = approval;
  setText("hitl-ticket", approval.ticket_id);
  setText("hitl-amount", String(approval.amount_cents));
  setText("hitl-reason", approval.reason);
  setText("hitl-requester", approval.human_sub);
  $("hitl-dialog").showModal();
}

async function decideHitl(decision) {
  const approval = state.pendingApproval;
  $("hitl-dialog").close();
  if (!approval) return;
  const res = await api(decision === "approve" ? "hitlApprove" : "hitlReject", {
    id: approval.approval_id,
  });
  setText(
    "hitl-status",
    res.ok ? decision + "d " + approval.approval_id : errorText(res)
  );
  state.pendingApproval = null;
  refreshHitl();
  refreshInspector();
}

/* ── Live Security Inspector ──────────────────────────────────────────── */

function startPolling(intervalMs) {
  stopPolling();
  refreshInspector();
  state.pollTimer = window.setInterval(refreshInspector, intervalMs);
}

function stopPolling() {
  if (state.pollTimer !== null) window.clearInterval(state.pollTimer);
  state.pollTimer = null;
}

async function refreshInspector() {
  if (!state.me) return;
  const corr = $("correlation-filter").value.trim();
  const res = await api("inspector", { query: corr ? { correlation_id: corr } : undefined });
  if (res.status === 401) {
    renderSignedOut();
    return;
  }
  if (!res.ok) {
    setText("inspector-status", "Telemetry unavailable (" + errorText(res) + ")");
    return;
  }
  const data = res.data;
  setText("inspector-status", "Updated " + new Date().toLocaleTimeString());
  setText("claims-user", JSON.stringify(data.user_token_claims, null, 2));
  const turn = data.last_agent_turn;
  setText(
    "claims-agent",
    turn
      ? JSON.stringify(
          { agent_handoff_token: turn.agent_handoff_claims, token_a: turn.token_a_summary },
          null,
          2
        )
      : "No chat yet."
  );
  const tools = $("tools-list");
  clear(tools);
  (turn ? turn.tools_discovered : []).forEach((name) => tools.appendChild(li(name)));
  const feed = $("audit-feed");
  clear(feed);
  data.events
    .slice()
    .reverse()
    .forEach((e) => {
      const ts = e.token_summary;
      const token = ts ? " token[azp=" + ts.azp + " aud=" + ts.aud.join(",") + " scope=" + ts.scope + "]" : "";
      feed.appendChild(
        li(
          e.timestamp_utc + " " + e.decision + " " + e.reason_code + " " + e.tool_or_route +
            " human=" + e.human_sub + " agent=" + e.agent_client_id + token,
          "decision-" + e.decision
        )
      );
    });
}

document.addEventListener("DOMContentLoaded", () => {
  bindForms();
  loadSession();
});
