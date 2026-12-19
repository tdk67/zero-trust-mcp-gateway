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
  createGrant: ["POST", "/api/grants"],
  listGrants: ["GET", "/api/grants"],
  revokeGrant: ["POST", "/api/grants/{id}/revoke"],
  createSchedule: ["POST", "/api/schedules"],
  listSchedules: ["GET", "/api/schedules"],
  pauseSchedule: ["POST", "/api/schedules/{id}/pause"],
  resumeSchedule: ["POST", "/api/schedules/{id}/resume"],
  endSchedule: ["POST", "/api/schedules/{id}/end"],
  runNowSchedule: ["POST", "/api/schedules/{id}/run-now"],
  listRuns: ["GET", "/api/runs"],
};
const NAVIGATION = { login: "/auth/login", register: "/auth/register" };
const IDEMPOTENT_ROUTES = new Set([
  "createTicket",
  "triageTicket",
  "refundTicket",
  "deleteTicket",
  "createGrant",
  "createSchedule",
]);
const DEFAULT_EXPIRY_WARNING_SECONDS = 3600;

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

function isSafeHttpUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl) return false;
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch (_err) {
    return false;
  }
}

function makeButton(label, onClick, opts) {
  const o = opts || {};
  const btn = document.createElement("button");
  btn.type = "button";
  btn.textContent = label;
  if (o.className) btn.className = o.className;
  if (o.disabled) btn.disabled = true;
  btn.addEventListener("click", onClick);
  return btn;
}

function expiryWarningText(expiresAt, warningSeconds) {
  if (!expiresAt) return "";
  const msLeft = Date.parse(expiresAt) - Date.now();
  if (Number.isNaN(msLeft)) return "";
  const secLeft = msLeft / 1000;
  if (secLeft <= 0) return "Expired";
  const threshold = typeof warningSeconds === "number" ? warningSeconds : DEFAULT_EXPIRY_WARNING_SECONDS;
  if (secLeft <= threshold) {
    return "Expiring soon (" + Math.max(1, Math.ceil(secLeft / 60)) + "m)";
  }
  return "";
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
  if (IDEMPOTENT_ROUTES.has(routeName)) {
    headers["Idempotency-Key"] = opts.idempotencyKey || crypto.randomUUID();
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
  refreshScheduler();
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
  $("form-grant").addEventListener("submit", createGrant);
  $("form-schedule").addEventListener("submit", createSchedule);
  $("btn-refresh-grants").addEventListener("click", refreshGrants);
  $("btn-refresh-schedules").addEventListener("click", refreshSchedules);
  $("btn-refresh-runs").addEventListener("click", refreshRuns);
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
    const item = document.createElement("li");
    const title = document.createElement("div");
    title.textContent =
      a.approval_id + ": " + a.ticket_id + " " + a.amount_cents + "c — " + a.reason;
    const warnText = expiryWarningText(
      a.expires_at,
      typeof a.expiry_warning_seconds === "number"
        ? a.expiry_warning_seconds
        : state.me.hitl_expiry_warning_seconds
    );
    if (warnText) {
      const badge = document.createElement("span");
      badge.className = "expiry-warning";
      badge.textContent = warnText;
      title.appendChild(badge);
    }
    item.appendChild(title);

    const meta = document.createElement("div");
    meta.className = "item-meta";
    const agentId = a.agent_client_id || "unknown";
    const distinctNote =
      agentId === "agent-scheduler" ? " (distinct approver required)" : "";
    meta.textContent =
      "agent=" + agentId + distinctNote + " expires=" + (a.expires_at || "n/a");
    item.appendChild(meta);

    const actions = document.createElement("div");
    actions.className = "item-actions";
    actions.appendChild(makeButton("Review", () => openHitlDialog(a)));
    item.appendChild(actions);
    list.appendChild(item);
  });
}

function openHitlDialog(approval) {
  state.pendingApproval = approval;
  setText("hitl-ticket", approval.ticket_id);
  setText("hitl-amount", String(approval.amount_cents));
  setText("hitl-reason", approval.reason);
  setText("hitl-requester", approval.human_sub);
  setText("hitl-agent", approval.agent_client_id || "unknown");
  setText("hitl-expires", approval.expires_at || "n/a");
  const warnText = expiryWarningText(
    approval.expires_at,
    typeof approval.expiry_warning_seconds === "number"
      ? approval.expiry_warning_seconds
      : state.me && state.me.hitl_expiry_warning_seconds
  );
  const badge = $("hitl-expiry-badge");
  badge.textContent = warnText;
  badge.classList.toggle("hidden", !warnText);
  $("hitl-distinct-note").classList.toggle(
    "hidden",
    approval.agent_client_id !== "agent-scheduler"
  );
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

/* ── Delegation Grants & Schedules ────────────────────────────────────── */

function canManageGrants() {
  return Boolean(state.me && state.me.allowed_scopes.includes("grants:manage"));
}

function refreshScheduler() {
  if (!canManageGrants()) return;
  refreshGrants();
  refreshSchedules();
  refreshRuns();
}

async function createGrant(ev) {
  ev.preventDefault();
  if (!canManageGrants()) return;
  setText("grant-form-status", "Creating grant…");
  $("grant-authorize-box").classList.add("hidden");
  const res = await api("createGrant", {
    body: {
      action: $("grant-action").value,
      lifetime_seconds: Number($("grant-lifetime").value),
    },
  });
  if (!res.ok) {
    setText("grant-form-status", errorText(res) + " (correlation " + res.correlationId + ")");
    return;
  }
  const d = res.data || {};
  setText(
    "grant-form-status",
    "Grant " + d.grant_id + " [" + d.status + "] expires " + (d.expires_at || "n/a")
  );
  if (isSafeHttpUrl(d.authorize_url)) {
    const link = $("grant-authorize-link");
    link.href = d.authorize_url;
    link.textContent = "Authorize grant " + d.grant_id;
    $("grant-authorize-box").classList.remove("hidden");
  } else if (d.authorize_url) {
    setText("grant-form-status", "Blocked unsafe authorize_url scheme from server.");
  }
  refreshGrants();
}

async function refreshGrants() {
  if (!canManageGrants()) return;
  const list = $("grants-list");
  clear(list);
  const res = await api("listGrants");
  if (!res.ok) {
    setText("grants-status", errorText(res));
    return;
  }
  const grants = Array.isArray(res.data) ? res.data : res.data.grants || [];
  setText("grants-status", grants.length + " grant(s)");
  grants.forEach((g) => {
    const item = document.createElement("li");
    const line = document.createElement("div");
    line.textContent =
      g.grant_id + " [" + g.status + "] " + g.action + " expires=" + (g.expires_at || "n/a");
    item.appendChild(line);

    const actions = document.createElement("div");
    actions.className = "item-actions";
    const terminal = g.status === "REVOKED" || g.status === "EXPIRED" || g.status === "INVALIDATED";
    actions.appendChild(
      makeButton("Revoke", () => revokeGrant(g.grant_id), {
        className: "danger",
        disabled: terminal,
      })
    );
    if (g.status === "ACTIVE") {
      actions.appendChild(
        makeButton("Use for schedule", () => {
          $("schedule-grant-id").value = g.grant_id;
        })
      );
    }
    item.appendChild(actions);
    list.appendChild(item);
  });
}

async function revokeGrant(grantId) {
  setText("grants-status", "Revoking " + grantId + "…");
  const res = await api("revokeGrant", { id: grantId });
  setText("grants-status", res.ok ? "Revoked " + grantId : errorText(res));
  refreshGrants();
  refreshSchedules();
}

async function createSchedule(ev) {
  ev.preventDefault();
  if (!canManageGrants()) return;
  const body = {
    grant_id: $("schedule-grant-id").value.trim(),
    interval_seconds: Number($("schedule-interval").value),
  };
  const rawWindow = $("schedule-approval-window").value.trim();
  if (rawWindow) body.approval_window_seconds = Number(rawWindow);
  setText("schedule-form-status", "Creating schedule…");
  const res = await api("createSchedule", { body });
  if (!res.ok) {
    setText("schedule-form-status", errorText(res) + " (correlation " + res.correlationId + ")");
    return;
  }
  const s = res.data || {};
  setText(
    "schedule-form-status",
    "Schedule " + s.schedule_id + " [" + s.status + "] next_due=" + (s.next_due_at || "n/a")
  );
  refreshSchedules();
}

async function refreshSchedules() {
  if (!canManageGrants()) return;
  const list = $("schedules-list");
  clear(list);
  const res = await api("listSchedules");
  if (!res.ok) {
    setText("schedules-status", errorText(res));
    return;
  }
  const schedules = Array.isArray(res.data) ? res.data : res.data.schedules || [];
  setText("schedules-status", schedules.length + " schedule(s)");
  schedules.forEach((s) => {
    const item = document.createElement("li");
    const line = document.createElement("div");
    line.textContent = s.schedule_id + " [" + s.status + "] grant=" + s.grant_id;
    item.appendChild(line);

    const meta = document.createElement("div");
    meta.className = "item-meta";
    meta.textContent =
      "interval=" + s.interval_seconds + "s" +
      " window=" + s.approval_window_seconds + "s" +
      " next_due=" + (s.next_due_at || "n/a") +
      " failures=" + (s.consecutive_failures ?? 0);
    item.appendChild(meta);

    const actions = document.createElement("div");
    actions.className = "item-actions";
    const ended = s.status === "ENDED";
    actions.appendChild(
      makeButton("Pause", () => scheduleAction("pauseSchedule", s.schedule_id), {
        disabled: ended || s.status === "PAUSED",
      })
    );
    actions.appendChild(
      makeButton("Resume", () => scheduleAction("resumeSchedule", s.schedule_id), {
        disabled: ended || s.status === "ACTIVE",
      })
    );
    actions.appendChild(
      makeButton("End", () => scheduleAction("endSchedule", s.schedule_id), {
        className: "danger",
        disabled: ended,
      })
    );
    actions.appendChild(
      makeButton("Run now", () => scheduleAction("runNowSchedule", s.schedule_id), {
        disabled: ended,
      })
    );
    item.appendChild(actions);
    list.appendChild(item);
  });
}

async function scheduleAction(routeName, scheduleId) {
  setText("schedules-status", "Updating " + scheduleId + "…");
  const res = await api(routeName, { id: scheduleId });
  if (!res.ok) {
    setText("schedules-status", errorText(res));
    return;
  }
  setText("schedules-status", "Updated " + scheduleId);
  refreshSchedules();
  if (routeName === "runNowSchedule") refreshRuns();
}

function buildRunReport(report) {
  const details = document.createElement("details");
  details.className = "run-report";
  const summary = document.createElement("summary");
  summary.textContent = "Report";
  details.appendChild(summary);

  const ul = document.createElement("ul");
  ul.className = "report-rows";
  if (Array.isArray(report)) {
    report.forEach((entry, idx) => {
      ul.appendChild(li("#" + (idx + 1) + ": " + formatReportValue(entry)));
    });
  } else if (report && typeof report === "object") {
    Object.keys(report).forEach((key) => {
      const val = report[key];
      if (Array.isArray(val) && val.length && typeof val[0] === "object") {
        ul.appendChild(li(key + " (" + val.length + "):"));
        val.forEach((entry) => {
          ul.appendChild(li("  - " + formatReportValue(entry)));
        });
      } else {
        ul.appendChild(li(key + ": " + formatReportValue(val)));
      }
    });
  }
  if (!ul.firstChild) {
    ul.appendChild(li("No report details."));
  }
  details.appendChild(ul);
  return details;
}

function formatReportValue(value) {
  if (value === null || value === undefined) return "none";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

async function refreshRuns() {
  if (!canManageGrants()) return;
  const list = $("runs-list");
  clear(list);
  const res = await api("listRuns");
  if (!res.ok) {
    setText("runs-status", errorText(res));
    return;
  }
  const runs = Array.isArray(res.data) ? res.data : res.data.runs || [];
  setText("runs-status", runs.length + " run(s)");
  runs.forEach((r) => {
    const item = document.createElement("li");
    const line = document.createElement("div");
    line.textContent =
      r.run_id + " [" + (r.outcome || "RUNNING") + "] trigger=" + r.trigger_type +
      " schedule=" + (r.schedule_id || "none");
    item.appendChild(line);

    const meta = document.createElement("div");
    meta.className = "item-meta";
    meta.textContent =
      "late=" + Boolean(r.late) +
      " coalesced=" + (r.coalesced ?? 1) +
      " started=" + (r.started_at || "n/a") +
      " finished=" + (r.finished_at || "n/a");
    item.appendChild(meta);

    if (r.report) {
      item.appendChild(buildRunReport(r.report));
    }
    list.appendChild(item);
  });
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
      const trigger = " trigger=" + (e.trigger_type || "interactive");
      const grantPart = e.grant_id ? " grant=" + e.grant_id : "";
      const schedulePart = e.schedule_id ? " schedule=" + e.schedule_id : "";
      const runPart = e.run_id ? " run=" + e.run_id : "";
      feed.appendChild(
        li(
          e.timestamp_utc + " " + e.decision + " " + e.reason_code + " " + e.tool_or_route +
            trigger + " human=" + e.human_sub + " agent=" + e.agent_client_id +
            grantPart + schedulePart + runPart + token,
          "decision-" + e.decision
        )
      );
    });
}

document.addEventListener("DOMContentLoaded", () => {
  bindForms();
  loadSession();
});
