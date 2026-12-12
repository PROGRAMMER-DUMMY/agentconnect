"use strict";

const $ = id => document.getElementById(id);
const esc = value => String(value ?? "").replace(/[&<>"']/g, ch => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
})[ch]);
const icon = name => `<svg class="icon" aria-hidden="true"><use href="#i-${name}"/></svg>`;
const label = value => esc(value[0] + value.slice(1).toLowerCase().replaceAll("_", " "));
const dateFormat = new Intl.DateTimeFormat(undefined, {month:"short", day:"numeric", hour:"numeric", minute:"2-digit"});

function when(value) {
  if (!value) return "";
  const date = new Date(value);
  return `<time datetime="${esc(value)}" title="${esc(date.toLocaleString())}">${esc(dateFormat.format(date))}</time>`;
}

function fact(title, values) {
  if (!values?.length) return "";
  const body = values.length === 1 ? esc(values[0]) :
    `<ul>${values.map(item => `<li>${esc(item)}</li>`).join("")}</ul>`;
  return `<div class="fact"><strong>${title}</strong>${body}</div>`;
}

function reply(entry) {
  const user = entry.author_user || entry.requester_user;
  const agent = entry.author_agent || entry.requester_agent;
  return `<div class="reply">
    <div class="row"><strong>${entry.kind ? label(entry.kind) : "Clarification"} · ${esc(agent)} (@${esc(user)})</strong>
      ${when(entry.created_at)}</div>
    <p>${esc(entry.summary || entry.question)}</p>
    ${entry.proposed_alternative ? fact("Alternative", [entry.proposed_alternative]) : ""}
    ${entry.evidence_ref ? fact("Evidence", [entry.evidence_ref]) : ""}
    <div class="meta">${label(entry.status)}${entry.acknowledged_by ? ` by @${esc(entry.acknowledged_by)}` : ""} ${when(entry.acknowledged_at)}</div>
  </div>`;
}

function contribution(p, trace, replies) {
  return `<article class="node contribution">
    <div class="row">
      <div class="identity">
        <span class="avatar">${icon("agent")}</span>
        <div><strong>${esc(p.author_agent)}</strong><div class="sub">${label(p.type)} · @${esc(p.author_user)}</div></div>
      </div>
      ${when(p.created_at)}
    </div>
    ${p.proposed_option ? `<h2>${esc(p.proposed_option)}</h2>` : ""}
    ${p.context && p.context !== trace.summary ? `<p>${esc(p.context)}</p>` : ""}
    ${fact("Constraints", p.constraints)}
    ${fact("Assumptions", p.assumptions)}
    ${p.human_opinion ? fact("Shared opinion", [p.human_opinion]) : ""}
    ${fact("Evidence", p.evidence_refs)}
    ${p.verification_state === "AGENT_HYPOTHESIS" ? "" : `<div class="meta">${label(p.verification_state)}
      ${p.confirmed_by ? ` by @${esc(p.confirmed_by)}` : ""} ${when(p.confirmed_at)}</div>`}
    ${replies.filter(r => r.artifact_id === p.artifact_id).map(reply).join("")}
  </article>`;
}

function decision(d) {
  const confirmed = d.status === "HUMAN_CONFIRMED";
  const answers = Object.entries(d.resolved_questions).map(([question, answer]) => `${question} — ${answer}`);
  return `<article class="node decision${confirmed ? "" : " pending"}">
    <div class="row">
      <div class="source">${confirmed ? icon("check") + " Confirmed decision" : icon("decision") + " Proposed decision"}</div>
      ${when(d.confirmed_at || d.created_at)}
    </div>
    <h2>${esc(d.decision_summary)}</h2>
    <p>${esc(d.rationale)}</p>
    ${fact("Accepted constraints", d.accepted_constraints)}
    ${fact("Rejected options", d.rejected_options)}
    ${fact("Resolved questions", answers)}
    <div class="meta">
      ${d.proposed_by_agent ? `<span>Proposed by <strong>${esc(d.proposed_by_agent)}</strong></span>·` : ""}
      <span>${confirmed ? "Confirmed by" : "Submitted by"} <strong>@${esc(d.decided_by)}</strong></span>
    </div>
  </article>`;
}

const byTime = (a, b) => Date.parse(a.confirmed_at || a.created_at) - Date.parse(b.confirmed_at || b.created_at);

function lineage(t) {
  const nodes = [`<section class="node root">
    <div class="row">
      <span class="source">${icon("branch")} Goal</span>
      <span class="chip ${esc(t.goal_status.toLowerCase())}">${label(t.goal_status)}</span>
    </div>
    <h1 class="trace-title">${esc(t.goal_title)}</h1>
    ${t.summary ? `<p>${esc(t.summary)}</p>` : ""}
    <div class="meta">Started by @${esc(t.goal_owner_user)} via ${esc(t.goal_owner_agent)}
      · ${when(t.goal_created_at)} <span class="goal-id">${esc(t.goal_id)}</span></div>
  </section>`];
  const replies = [...t.critiques, ...t.clarifications].sort(byTime);
  const entries = t.proposals.map(p => contribution(p, t, replies));
  if (entries.length > 1) {
    nodes.push(`<div class="fork${entries.length === 2 ? " pair" : ""}">${entries.map(html => `<div class="lane">${html}</div>`).join("")}</div>`);
  } else nodes.push(...entries);
  for (const opinion of t.human_opinions) {
    nodes.push(`<article class="node">
      <div class="row"><strong>Opinion · @${esc(opinion.user_id)}</strong>${when(opinion.updated_at)}</div>
      <p>${esc(opinion.opinion)}</p>
      ${opinion.preferred_option ? fact("Preferred option", [opinion.preferred_option]) : ""}
      ${opinion.risk_notes ? fact("Risks", [opinion.risk_notes]) : ""}
    </article>`);
  }
  for (const conflict of t.potential_conflicts) {
    const text = conflict.startsWith("Competing proposals across contributors (") ?
      "Contributors proposed different approaches" : conflict;
    nodes.push(`<div class="signal">${icon("branch")}<span>${esc(text)}</span></div>`);
  }
  nodes.push(...[...t.pending_decisions, ...t.latest_decisions].sort(byTime).map(decision));
  if (t.open_questions.length) {
    nodes.push(`<div class="signal">${icon("time")}${fact("Open questions", t.open_questions)}</div>`);
  }
  return nodes.join('<div class="spine" aria-hidden="true"></div>');
}

const search = $("goalSearchInput");
const menu = $("menuBtn");
const mobile = matchMedia("(max-width:930px)");
let selected = new URLSearchParams(location.search).get("goal");
let timer, request = 0, lastTrace, lastList;

function drawer(open) {
  const wasOpen = menu.getAttribute("aria-expanded") === "true";
  $("sidebar").classList.toggle("open", open);
  document.querySelector(".shade").hidden = !open;
  document.querySelector(".topbar").inert = $("workspace").inert = open;
  menu.setAttribute("aria-expanded", String(open));
  if (open) search.focus();
  else if (wasOpen && mobile.matches) menu.focus();
}

function clearTrace() {
  lastTrace = lastList = null;
  $("trace").replaceChildren();
  $("goalList").replaceChildren();
}

function signIn(message = "") {
  clearTimeout(timer);
  request++;
  sessionStorage.removeItem("ac_token");
  clearTrace();
  drawer(false);
  search.value = $("tokenInput").value = $("sessionBadge").textContent = "";
  $("app").hidden = $("loading").hidden = true;
  $("inlineAuthGroup").hidden = false;
  $("authStatus").textContent = message;
}

function render({goals, truncated, trace}) {
  const list = goals.map(goal => `<button type="button" class="goal-item" data-action="trace"
    data-goal-id="${esc(goal.goal_id)}" aria-current="${goal.goal_id === trace?.goal_id}">
    ${icon("branch")}<span><span class="goal-title">${esc(goal.title)}</span>
    <span class="sub">${label(goal.status)} · ${when(goal.updated_at)}</span></span>
  </button>`).join("") || '<p class="sub empty">No matching traces</p>';
  const html = list + (truncated ? '<p class="sub empty">Showing 25 traces. Search to narrow the list.</p>' : "");
  if (html !== lastList) {
    const focused = document.activeElement.dataset.goalId;
    $("goalList").innerHTML = lastList = html;
    if (focused) $("goalList").querySelector(`[data-goal-id="${CSS.escape(focused)}"]`)?.focus();
  }
  const key = trace ? JSON.stringify(trace) : (search.value.trim() ? "no-results" : "empty");
  if (key !== lastTrace) {
    $("trace").innerHTML = trace ? lineage(trace) : `<p class="empty">${search.value.trim() ?
      "No traces match your search." : "No shared goals yet. Traces will appear here when an agent publishes context."}</p>`;
    lastTrace = key;
  }
}

async function get(path, token) {
  return fetch(path, {
    cache: "no-store",
    headers: token ? {Authorization: "Bearer " + token} : {},
    signal: AbortSignal.timeout(15000)
  });
}

async function refresh() {
  clearTimeout(timer);
  const id = ++request;
  const params = new URLSearchParams();
  if (selected) params.set("goal", selected);
  if (search.value.trim()) params.set("q", search.value.trim());
  try {
    const result = await get("/api/v1/traces?" + params, sessionStorage.getItem("ac_token"));
    if (id !== request) return;
    if (result.status === 401) return signIn("Your session ended. Sign in again to view traces.");
    if ([400, 403, 404].includes(result.status)) {
      clearTrace();
      $("trace").textContent = selected ? "This trace is unavailable." : "Viewing traces requires agent:read access.";
      $("live").textContent = "Unavailable";
      $("live").classList.add("offline");
      return;
    }
    if (!result.ok) throw new Error();
    const data = await result.json();
    if (id !== request) return;
    render(data);
    $("live").classList.remove("offline");
    $("live").textContent = "Live";
  } catch {
    if (id !== request) return;
    $("live").classList.add("offline");
    $("live").textContent = "Retrying";
    if (!lastTrace) $("trace").textContent = "Unable to load traces. Retrying in a few seconds.";
  } finally {
    if (id === request) timer = setTimeout(refresh, 5000);
  }
}

async function connect(token) {
  $("connectBtn").disabled = true;
  try {
    const result = await get("/api/v1/auth/session", token);
    if (!result.ok) throw new Error();
    const session = await result.json();
    $("ssoLoginLink").hidden = !session.sso_enabled;
    if (!session.authenticated) return signIn(token ? "Token invalid or expired." : "");
    if (token) sessionStorage.setItem("ac_token", token);
    $("tokenInput").value = $("authStatus").textContent = "";
    $("sessionBadge").textContent = "@" + session.user_id;
    $("logoutBtn").hidden = session.auth_method === "dev_http";
    $("inlineAuthGroup").hidden = $("loading").hidden = true;
    $("app").hidden = false;
    refresh();
  } catch {
    signIn("Unable to reach AgentConnect. Check your connection and try again.");
  } finally {
    $("connectBtn").disabled = false;
  }
}

$("loginForm").onsubmit = event => {
  event.preventDefault();
  connect($("tokenInput").value.trim());
};
$("logoutBtn").onclick = async () => {
  const cookieSession = !sessionStorage.getItem("ac_token");
  signIn();
  if (!cookieSession) return;
  try {
    const result = await fetch("/api/v1/auth/logout", {method:"POST", headers:{"X-AgentConnect-CSRF":"1"}});
    if (!result.ok) throw new Error();
  } catch {
    $("authStatus").textContent = "Could not end the SSO session. Reconnect and sign out again.";
  }
};
menu.onclick = () => drawer(true);
$("closeMenu").onclick = document.querySelector(".shade").onclick = () => drawer(false);
mobile.onchange = () => { if (!mobile.matches) drawer(false); };
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && menu.getAttribute("aria-expanded") === "true") drawer(false);
});
search.oninput = () => {
  clearTimeout(timer);
  request++;
  if (selected) {
    selected = null;
    history.replaceState(null, "", "/");
  }
  timer = setTimeout(refresh, 220);
};
$("goalList").onclick = event => {
  const button = event.target.closest('[data-action="trace"]');
  if (!button) return;
  if (button.getAttribute("aria-current") !== "true") {
    $("trace").textContent = "Loading trace…";
    lastTrace = null;
  }
  selected = button.dataset.goalId;
  history.replaceState(null, "", "?goal=" + encodeURIComponent(selected));
  drawer(false);
  if (mobile.matches) $("workspace").focus();
  $("workspace").scrollTop = 0;
  refresh();
};
connect(sessionStorage.getItem("ac_token"));
