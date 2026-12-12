const tokenEl = document.getElementById('tokenInput');
const searchEl = document.getElementById('goalSearchInput');
const statusFilterEl = document.getElementById('statusFilter');
const autoRefreshBtn = document.getElementById('autoRefreshBtn');
const toggleConnectorsBtn = document.getElementById('toggleConnectorsBtn');
const connectorsPanel = document.getElementById('connectorsPanel');
const ssoLoginLink = document.getElementById('ssoLoginLink');
const sessionBadge = document.getElementById('sessionBadge');
const logoutBtn = document.getElementById('logoutBtn');
const inlineAuthGroup = document.getElementById('inlineAuthGroup');
const settingsBtn = document.getElementById('settingsBtn');
const settingsMenu = document.getElementById('settingsMenu');
const settingsWrap = document.getElementById('settingsWrap');
const headerBreadcrumb = document.getElementById('headerBreadcrumb');
const connectionDrawer = document.getElementById('connectionDrawer');

tokenEl.value = sessionStorage.getItem('ac_token') || '';
let selectedGoalId = null;
let autoRefreshTimer = null;
let activeTab = 'overview';
let groupingMode = 'flat';
let collapsedGroups = {};
let lastGoals = [];
let goalListRequest = 0;
let lastGoalDetail = null;
let lastGrantsData = { grants: [] };
let lastGoalEvents = [];
let timelineNewestFirst = true;

const app = document.getElementById('app');
const homePanel = document.getElementById('homePanel');
const panel = document.getElementById('detailPanel');
const workspace = document.getElementById('workspace');
const authStatus = document.getElementById('authStatus');
const sidebar = document.getElementById('sidebar');
const menuBtn = document.getElementById('menuBtn');
const mobile = matchMedia('(max-width:970px)');
let reviews = [];
let truncated = false;
let session = {};
let detailRequest = 0;
let accountVersion = 0;
let confirmedToken = tokenEl.value;
const can = scope => session.scopes?.includes('admin:*') || session.scopes?.includes(scope);
const icon = name => `<svg class="icon" aria-hidden="true"><use href="#i-${name}"/></svg>`;
const label = value => String(value || '').toLowerCase().replaceAll('_',' ').replace(/^./, c => c.toUpperCase());
const initial = value => esc(Array.from(value || '?')[0].toUpperCase());
const visibility = {TEAM_PUBLIC:'Workspace', PROJECT_ACL:'Selected people and groups', PRIVATE_ONLY:'Only the owner'};
const tabNames = {overview:'Compare', discussion:'Discussion', timeline:'Activity', actions:'Decisions', acl:'Access'};

function fmtDateTime(iso) {
  if (!iso) return '—';
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return String(iso);
  return dt.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit'
  });
}

function fmtRelative(iso) {
  if (!iso) return '';
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return '';
  const diffSec = Math.round((dt.getTime() - Date.now()) / 1000);
  const abs = Math.abs(diffSec);
  if (abs < 45) return diffSec <= 0 ? 'just now' : 'in <1m';
  const mins = Math.round(abs / 60);
  if (mins < 60) return diffSec <= 0 ? (mins + 'm ago') : ('in ' + mins + 'm');
  const hrs = Math.round(mins / 60);
  if (hrs < 48) return diffSec <= 0 ? (hrs + 'h ago') : ('in ' + hrs + 'h');
  const days = Math.round(hrs / 24);
  return diffSec <= 0 ? (days + 'd ago') : ('in ' + days + 'd');
}

function buildTimelineItems(d, grantsData, eventsList) {
  const items = [];
  const pushItem = (ts, kind, badgeCls, dotCls, informant, agent, title, detail) => {
    if (!ts) return;
    const ms = new Date(ts).getTime();
    items.push({
      ts,
      ms: Number.isNaN(ms) ? 0 : ms,
      kind,
      badgeCls,
      dotCls,
      informant,
      agent,
      title,
      detail
    });
  };

  if (d.goal_created_at) {
    pushItem(
      d.goal_created_at,
      'GOAL CREATED',
      'b-active',
      'dot-dark',
      d.goal_owner_user || 'owner',
      d.goal_owner_agent || '',
      'Opened ' + d.goal_title,
      d.goal_external_ref ? ('Source: ' + d.goal_external_ref) : (d.goal_origin_node ? ('Node: ' + d.goal_origin_node) : '')
    );
  }

  (d.proposals || []).forEach(p => {
    pushItem(
      p.created_at,
      p.type || 'PROPOSAL',
      'b-ci',
      '',
      p.author_user,
      p.author_agent,
      p.proposed_option || ('Published ' + p.artifact_id),
      p.human_opinion ? ('Stance: ' + p.human_opinion) : (p.constraints || []).join(' · ')
    );
    if (p.confirmed_at && p.confirmed_by) {
      pushItem(
        p.confirmed_at,
        'HUMAN_CONFIRMED',
        'b-human',
        'dot-ok',
        p.confirmed_by,
        'human',
        'Verified proposal ' + p.artifact_id,
        p.proposed_option || ''
      );
    }
  });

  (d.human_opinions || []).forEach(o => {
    pushItem(
      o.updated_at || o.created_at,
      'OPINION',
      'b-human',
      'dot-dark',
      o.user_id,
      'human',
      o.opinion,
      o.preferred_option ? ('Preferred: ' + o.preferred_option) : ''
    );
  });

  (d.critiques || []).forEach(c => {
    pushItem(
      c.created_at,
      c.status === 'DISPUTED_NEEDS_HUMAN' ? 'DISPUTED CRITIQUE' : (c.kind || 'CRITIQUE'),
      c.status === 'DISPUTED_NEEDS_HUMAN' ? 'b-conflict' : 'b-hyp',
      c.status === 'DISPUTED_NEEDS_HUMAN' ? 'dot-warn' : 'dot-ember',
      c.author_user,
      c.author_agent,
      c.summary,
      'On ' + c.artifact_id + ' · ' + c.evidence_ref
    );
    if (c.acknowledged_at && c.acknowledged_by) {
      pushItem(
        c.acknowledged_at,
        'ACKNOWLEDGED',
        'b-ci',
        'dot-ok',
        c.acknowledged_by,
        'human',
        'Acknowledged critique ' + c.critique_id,
        c.summary
      );
    }
  });

  ((grantsData && grantsData.grants) || []).forEach(g => {
    pushItem(
      g.created_at,
      'GRANT REQUEST',
      'b-stale',
      'dot-ember',
      g.requester_user,
      g.requester_agent,
      g.question,
      'Requested from @' + g.granter_user + ' (' + g.status + ')'
    );
    if (g.resolved_at) {
      pushItem(
        g.resolved_at,
        'GRANT ' + g.status,
        g.status === 'APPROVED' || g.status === 'CONSUMED' ? 'b-human' : 'b-conflict',
        g.status === 'DENIED' ? 'dot-warn' : 'dot-ok',
        g.granter_user,
        'human',
        'Clarification grant ' + g.grant_id + ' ' + String(g.status || '').toLowerCase(),
        g.response_extract || g.reason || ''
      );
    }
  });

  [...(d.pending_decisions || []), ...(d.latest_decisions || [])].forEach(dec => {
    pushItem(
      dec.created_at,
      dec.status === 'PENDING_HUMAN' ? 'STAGED DECISION' : 'DECISION RECORDED',
      dec.status === 'PENDING_HUMAN' ? 'b-stale' : 'b-human',
      dec.status === 'PENDING_HUMAN' ? 'dot-ember' : 'dot-dark',
      dec.decided_by,
      dec.proposed_by_agent || 'human',
      dec.decision_summary,
      dec.rationale
    );
    if (dec.confirmed_at) {
      pushItem(
        dec.confirmed_at,
        'HUMAN_CONFIRMED',
        'b-human',
        'dot-ok',
        dec.decided_by,
        'human',
        'Confirmed decision: ' + dec.decision_summary,
        'At goal rev ' + dec.goal_revision
      );
    }
  });

  const coveredEvents = new Set([
    'GOAL_CREATED',
    'ARTIFACT_PUBLISHED',
    'ARTIFACT_CONFIRMED',
    'CRITIQUE_POSTED',
    'HUMAN_OPINION_UPDATED',
    'DECISION_PROPOSED',
    'CLARIFICATION_REQUESTED',
    'CLARIFICATION_RESOLVED'
  ]);
  (eventsList || []).forEach(ev => {
    if (ev.goal_id !== d.goal_id) return;
    const isRejectedDecision = ev.event_type === 'DECISION_RECORDED' && ev.payload && ev.payload.approved === false;
    if (ev.event_type === 'DECISION_RECORDED' && !isRejectedDecision) return;
    if (coveredEvents.has(ev.event_type)) return;
    pushItem(
      ev.created_at,
      ev.event_type || 'EVENT',
      isRejectedDecision ? 'b-conflict' : 'b-active',
      isRejectedDecision ? 'dot-warn' : '',
      ev.actor_user || 'system',
      (ev.payload && (ev.payload.agent_id || ev.payload.author_agent || ev.payload.source)) || 'event',
      isRejectedDecision ? 'Decision Rejected' : label(ev.event_type || 'SYSTEM_EVENT'),
      (ev.payload && (ev.payload.summary || ev.payload.decision_summary || ev.payload.reason || ev.payload.title)) || ('Target: ' + ((ev.target_users || []).join(', ') || 'workspace'))
    );
  });

  items.sort((a, b) => timelineNewestFirst ? (b.ms - a.ms) : (a.ms - b.ms));
  return items;
}

function headers() {
  const h = {
    'Content-Type': 'application/json',
    'X-AgentConnect-CSRF': '1'
  };
  const t = confirmedToken;
  if (t) h['Authorization'] = 'Bearer ' + t;
  return h;
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}

function statusBadgeClass(st) {
  if (st === 'STALE') return 'b-stale';
  if (st === 'CONVERGED') return 'b-converged';
  if (st === 'CLOSED') return 'b-closed';
  return 'b-active';
}

function statusDotClass(st) {
  if (st === 'STALE') return 'dot-stale';
  if (st === 'CONVERGED') return 'dot-converged';
  if (st === 'CLOSED') return 'dot-closed';
  return 'dot-active';
}

function closeSettingsMenu() {
  if (settingsMenu) settingsMenu.hidden = true;
  if (settingsBtn) settingsBtn.setAttribute('aria-expanded', 'false');
}


function updateGroupingControls() {
  document.querySelectorAll('[data-action="set-grouping"]').forEach(button => {
    const selected = button.dataset.group === groupingMode;
    button.classList.toggle('active', selected);
    button.setAttribute('aria-pressed', String(selected));
  });
}

function syncConnectionDrawer() {
  document.getElementById('connectionDrawerBody').innerHTML = `
    <p>Connected as <strong>@${esc(session.user_id)}</strong></p>
    <p class="sub">${session.auth_method === 'dev_http' ? 'Local development' : 'Authenticated session'} · ${can('human:confirm') ? 'Can review decisions' : 'Cannot confirm decisions'}</p>
    <details><summary>Permissions</summary><code>${esc((session.scopes || []).join(', '))}</code></details>
    <div class="form-stack">
      <label>Switch account<input id="drawerTokenInput" type="password" autocomplete="off" placeholder="Paste a different dashboard token"></label>
      <div class="row"><button type="button" data-action="apply-drawer-token">Connect</button>
      ${confirmedToken ? '<button type="button" class="secondary" data-action="clear-drawer-token">Disconnect</button>' : ''}</div>
    </div>`;
}

async function apiJson(url, opts) {
  const reqOpts = Object.assign({ credentials: 'same-origin' }, opts || {});
  const res = await fetch(url, reqOpts);
  const ctype = res.headers.get('content-type') || '';
  const data = ctype.includes('application/json') ? await res.json() : { error: await res.text() };
  if (!res.ok) {
    const error = new Error(data.error || ('HTTP ' + res.status));
    error.status = res.status;
    throw error;
  }
  return data;
}


function statusBadge(status) {
  return `<span class="badge ${statusBadgeClass(status)}"><span class="state-dot"></span>${esc(label(status))}</span>`;
}

function renderGoalRow(g, indentChild) {
  const selected = selectedGoalId === g.goal_id;
  const meta = [indentChild ? label(g.status) : '@' + g.owner_user, fmtRelative(g.updated_at)];
  return `<button type="button" class="goal-item ${selected ? 'active' : ''}" data-action="select-goal"
      data-goal-id="${esc(g.goal_id)}" aria-current="${selected}" title="${esc(g.title)}">
      <span class="state-dot ${statusDotClass(g.status)}" title="${esc(label(g.status))}"></span>
      <span><span class="goal-title">${esc(g.title)}</span><span class="small">${esc(meta.join(' · '))}</span></span>
    </button>`;
}

function renderGoalTree() {
  const list = document.getElementById('goalList');
  document.querySelector('.home-btn').setAttribute('aria-current', String(!selectedGoalId));
  const focused = list.contains(document.activeElement) ? document.activeElement : null;
  list.innerHTML = goalTreeHtml();
  if (focused) {
    const key = ['goalId', 'groupKey', 'tab'].find(k => focused.dataset[k]);
    if (key) {
      const replacement = [...list.querySelectorAll('button')].find(b => b.dataset[key] === focused.dataset[key]);
      replacement?.focus({ preventScroll: true });
    }
  }
}

function goalTreeHtml() {
  if (!lastGoals.length) {
    return '<div class="empty">No matching goals.</div>';
  }

  if (groupingMode === 'flat') {
    return lastGoals.map(g => renderGoalRow(g, false)).join('');
  }

  const buckets = new Map();
  lastGoals.forEach(g => {
    const key = groupingMode === 'tag'
      ? ((g.domain_tags && g.domain_tags[0]) ? ('#' + g.domain_tags[0]) : 'untagged')
      : ('@' + (g.owner_user || 'unknown'));
    if (!buckets.has(key)) buckets.set(key, []);
    buckets.get(key).push(g);
  });

  return Array.from(buckets.entries()).map(([groupKey, items]) => {
    const collapsed = Boolean(collapsedGroups[groupKey]);
    const glyph = groupKey.replace(/^[@#]/, '').slice(0, 1).toUpperCase() || 'G';
    return `
      <div class="tree-group">
        <button type="button" class="tree-group-head" data-action="toggle-group" aria-expanded="${!collapsed}" data-group-key="${esc(groupKey)}">
          <span class="avatar-mini">${esc(glyph)}</span>
          <span>${esc(groupKey)}</span>
          <span class="group-count num">${esc(items.length)}</span>${icon('down')}
        </button>
        ${collapsed ? '' : `<div class="tree-children">${items.map(g => renderGoalRow(g, groupingMode === 'owner')).join('')}</div>`}
      </div>
    `;
  }).join('');
}

function renderHome() {
  const pending = reviews.filter(r => r.status === 'PENDING_HUMAN');
  const confirmed = reviews.filter(r => r.status === 'HUMAN_CONFIRMED');
  const active = lastGoals.filter(g => g.status === 'ACTIVE');
  const count = pending.reduce((n, r) => n + r.total, 0);
  document.getElementById('reviewCount').textContent = count || '';
  if (selectedGoalId) return;
  const filtered = searchEl.value.trim() || statusFilterEl.value;
  const row = (g, r) => {
    const draft = r?.status === 'PENDING_HUMAN';
    return `<button type="button" class="review-row" data-action="select-goal" data-goal-id="${esc(g.goal_id)}">
      ${draft ? `<span class="avatar">${icon('decision')}</span>` : r ? `<span class="badge b-human">${icon('check')}</span>` : `<span class="state-dot ${statusDotClass(g.status)}"></span>`}
      <span class="copy"><span class="review-text">${esc(g.title)}</span>
        <span class="sub review-text">${r ? esc(r.decision_summary) : esc('@' + g.owner_user + (g.domain_tags.length ? ' · ' + g.domain_tags.join(', ') : ''))}</span>
      </span>
      ${draft ? `<span class="badge b-stale">${r.total > 1 ? r.total + ' drafts' : 'Needs review'}</span>` : r ? '' : statusBadge(g.status)}
      <span class="time-pill">${esc(fmtRelative(r?.updated_at || g.updated_at))}</span>${icon('arrow')}
    </button>`;
  };
  const group = (title, html) => `<section class="section-block"><div class="section-head"><h2>${title}</h2></div><div class="list-card">${html}</div></section>`;
  const decisionRows = list => list.map(r => row(lastGoals.find(g => g.goal_id === r.goal_id), r)).join('');
  const goals = filtered ? lastGoals : active;
  homePanel.innerHTML = `<h1>Review inbox</h1>
    <p class="summary">${filtered ? 'Showing goals that match your filters.' : 'See what needs your input and what the team has decided.'}</p>
    ${lastGoals.length ? `
      ${group('Pending review', decisionRows(pending) || '<div class="empty">No drafts awaiting review in these goals.</div>')}
      ${goals.length ? group(filtered ? 'Matching goals' : 'Active goals', goals.map(g => row(g)).join('')) : ''}
      ${confirmed.length ? group('Recent decisions', decisionRows(confirmed)) : ''}
      ${!filtered && !active.length && !confirmed.length && !pending.length ? group('Other goals', lastGoals.map(g => row(g)).join('')) : ''}
      ${truncated || lastGoals.length === 25 ? '<p class="sub section-block">Showing the most relevant goals. Search or filter to find more.</p>' : ''}
    ` : `<div class="card section-block"><h2>${filtered ? 'No matching goals' : 'No goals yet'}</h2>
      <p class="sub">${filtered ? 'Try another search or change your status filter.' : 'Ask a connected assistant to check existing goals and publish a proposal. It will appear here for review.'}</p></div>`}`;
}

async function loadGoals() {
  const request = ++goalListRequest;
  authStatus.textContent = '';
  const params = new URLSearchParams({review: '1'});
  if (searchEl.value.trim()) params.set('q', searchEl.value.trim());
  if (statusFilterEl.value) params.set('status', statusFilterEl.value);
  try {
    const data = await apiJson('/api/v1/goals?' + params, {headers: headers()});
    if (request !== goalListRequest) return;
    lastGoals = data.goals;
    reviews = data.reviews || [];
    truncated = data.truncated;
    renderGoalTree();
    renderHome();
  } catch (err) {
    if (request !== goalListRequest) return;
    if ([401,403].includes(err.status)) resetAccount();
    authStatus.textContent = err.message;
  }
}

function _hasUnsavedDetailDraft() {
  const panel = document.getElementById('detailPanel');
  if (!panel) return false;
  const active = document.activeElement;
  if (active && panel.contains(active) && ['INPUT', 'TEXTAREA', 'SELECT'].includes(active.tagName)) {
    return true;
  }
  return [...panel.querySelectorAll('input, textarea, select')].some(el => {
    if (el.type === 'checkbox') return el.checked !== el.defaultChecked;
    if (el.tagName === 'SELECT') {
      const initial = el.querySelector('option[selected]') || el.options[0];
      return el.value !== initial.value;
    }
    return el.value !== el.defaultValue;
  });
}


function lines(title, values) {
  return values?.length ? `<div><div class="muted-label">${title}</div><ul>${values.map(v => `<li>${esc(v)}</li>`).join('')}</ul></div>` : '';
}
function stamp(ts) {
  return ts ? `<time class="time-pill" title="${esc(fmtDateTime(ts))}" datetime="${esc(ts)}">${esc(fmtRelative(ts))}</time>` : '';
}
function section(title, body) {
  return body ? `<section class="section-block"><div class="section-head"><h2>${title}</h2></div>${body}</section>` : '';
}

function proposal(p) {
  const verified = p.verification_state === 'HUMAN_CONFIRMED';
  const ci = p.verification_state === 'CI_VERIFIED';
  const verify = p.verification_state === 'AGENT_HYPOTHESIS' && can('human:confirm');
  const state = verified ? 'Verified' : ci ? 'CI verified' : p.verification_state === 'AGENT_HYPOTHESIS' ? 'Proposed' : label(p.verification_state);
  return `<article class="proposal-col">
    <div class="proposal-head">
      <div class="identity"><span class="avatar">${icon('agent')}</span>
        <div><strong>${esc(p.author_agent)}</strong><div class="sub">@${esc(p.author_user)}</div></div>
      </div>
      <span class="badge ${verified ? 'b-human' : ci ? 'b-ci' : ''}">${esc(state)}</span>
    </div>
    ${p.proposed_option ? `<h3 class="proposal-title">${esc(p.proposed_option)}</h3>` : ''}
    ${p.human_opinion ? `<p>${esc(p.human_opinion)}</p>` : ''}
    ${lines('Constraints',p.constraints)}
    ${lines('Assumptions',p.assumptions)}
    ${lines('Evidence',p.evidence_refs)}
    ${lines('Open questions',p.open_questions)}
    ${p.confirmed_by ? `<p class="sub">Verified by @${esc(p.confirmed_by)} ${stamp(p.confirmed_at)}</p>` : ''}
    <div class="proposal-footer">
      <details><summary>Source</summary><div class="small">${esc(label(p.type))} · ${esc(fmtDateTime(p.created_at))}<br><code>${esc(p.artifact_id)}</code></div></details>
      ${verify ? `<button class="text-btn" data-action="confirm-artifact" data-artifact-id="${esc(p.artifact_id)}" data-revision="${esc(p.revision)}" title="Verify this proposal without confirming a team decision">${icon('check')} Verify proposal</button>` : ''}
    </div>
  </article>`;
}

function decisionCard(dec, disputedCount) {
  const pending = dec.status === 'PENDING_HUMAN';
  const id = esc(dec.decision_id);
  return `<article class="approval-card">
    <div class="comment-head">
      <span class="badge ${pending ? 'b-stale' : 'b-human'}">${pending ? 'Needs review' : 'Confirmed'}</span>
      <span>@${esc(dec.decided_by)}${dec.proposed_by_agent ? ' · ' + esc(dec.proposed_by_agent) : ''}</span>
      ${stamp(dec.confirmed_at || dec.created_at)}
    </div>
    <h3>${esc(dec.decision_summary)}</h3>
    <p class="sub">${esc(dec.rationale)}</p>
    ${lines('Accepted constraints',dec.accepted_constraints)}
    ${lines('Rejected options',dec.rejected_options)}
    ${lines('Resolved questions',Object.entries(dec.resolved_questions || {}).map(([k,v]) => k + ' — ' + v))}
    ${pending && can('human:confirm') ? `
      ${disputedCount ? `<p class="notice">Confirming will also acknowledge ${disputedCount} disputed critiques.</p>` : ''}
      <div class="actions">
        <label class="check"><input type="checkbox" id="converge_${id}">Also mark goal converged</label>
        <div class="row">
          <button class="danger" data-action="confirm-decision" data-decision-id="${id}" data-approve="false">Reject</button>
          <button data-action="confirm-decision" data-decision-id="${id}" data-approve="true">${icon('check')} Confirm Decision</button>
        </div>
      </div>` : ''}
  </article>`;
}

function grantCard(g) {
  const id = esc(g.grant_id);
  const respond = can('human:confirm') && (g.granter_user === session.user_id || can('admin:*'));
  return `<article class="card">
    <div class="comment-head">@${esc(g.requester_user)} · ${esc(g.requester_agent)} asked @${esc(g.granter_user)} ${stamp(g.created_at)}</div>
    <h3>${esc(g.question)}</h3>
    <p class="sub">${esc(g.reason)}${g.expires_at ? ' · Expires ' + esc(fmtDateTime(g.expires_at)) : ''}</p>
    ${respond ? `<div class="form-stack">
      <label>Answer to share once<input id="grantExtract_${id}" placeholder="Share only the requested information"></label>
      <div class="row"><button data-action="resolve-grant" data-grant-id="${id}" data-approve="true">Approve</button>
      <button class="danger" data-action="resolve-grant" data-grant-id="${id}" data-approve="false">Deny</button></div>
    </div>` : '<p class="sub">Waiting for the author to respond.</p>'}
  </article>`;
}

function renderGoalDetail() {
  const d = lastGoalDetail;
  const match = lastGoals.find(g => g.goal_id === d.goal_id);
  const owner = d.goal_owner_user || match?.owner_user;
  const vis = d.goal_visibility;
  const editAccess = can('admin:*') || (owner === session.user_id && (can('agent:write') || can('human:confirm')));
  const review = can('human:confirm');
  const reopen = review && ['CLOSED','CONVERGED','STALE'].includes(d.goal_status);
  const goalAttrs = `data-goal-id="${esc(d.goal_id)}" data-revision="${esc(d.goal_revision)}"`;
  const title = esc(d.goal_title);
  headerBreadcrumb.textContent = d.goal_title;
  document.title = d.goal_title + ' · AgentConnect';
  const conflicts = d.potential_conflicts || [];
  const difference = conflicts[0]?.startsWith('Competing proposals')
    ? 'The agents recommend different approaches' : 'One difference to review';
  const warning = conflicts.length ? `<div class="notice">${icon('branch')}<details>
    <summary>${conflicts.length === 1 ? difference : conflicts.length + ' differences to review'} ${icon('down')}</summary>
    <ul>${conflicts.map(c => `<li>${esc(c)}</li>`).join('')}</ul>
  </details></div>` : '';
  const disputed = d.disputed_critiques || [];
  const pending = d.pending_decisions.map(dec => decisionCard(dec,disputed.length)).join('');
  const recorded = [...d.latest_decisions].reverse().map(dec => decisionCard(dec,0)).join('');
  const grants = lastGrantsData.grants.filter(g => g.status === 'PENDING_CONSENT').map(grantCard).join('');
  const comparison = `
    ${section('Agent proposals',warning + `<div class="grid2">${d.proposals.map(proposal).join('') || '<p class="sub">No proposals yet.</p>'}</div>`)}
    ${section('Draft decision' + (d.pending_decisions.length > 1 ? 's' : ''),pending)}
    ${section('Clarification requests',grants)}
    ${section('Confirmed decisions',recorded)}`;

  const opinions = d.human_opinions.map(o => `<article class="timeline-row">
    <div class="comment-head"><span class="avatar-mini">${initial(o.user_id)}</span><strong>@${esc(o.user_id)}</strong>${stamp(o.updated_at || o.created_at)}</div>
    <p>${esc(o.opinion)}</p>${o.preferred_option ? `<p class="sub">Preferred option · ${esc(o.preferred_option)}</p>` : ''}
  </article>`).join('');
  const critiques = disputed.map(c => `<article class="card">
    <div class="comment-head"><span class="badge b-conflict">Disputed</span>@${esc(c.author_user)} · ${esc(c.author_agent)} ${stamp(c.created_at)}</div>
    <p>${esc(c.summary)}</p><p class="sub">${esc(c.artifact_id)} · ${esc(c.evidence_ref)}</p>
    ${review ? `<button class="secondary" data-action="ack-critique" data-critique-id="${esc(c.critique_id)}">Acknowledge critique</button>` : ''}
  </article>`).join('');
  const discussion = `${section('Disputed critiques',critiques)}
    ${section('Team discussion', opinions ? `<div class="card">${opinions}</div>` : '<p class="sub">No comments yet.</p>')}
    ${review ? `<div class="card section-block"><h2>Your perspective</h2>
      <div class="form-stack">
        <label>Comment<textarea id="opText" rows="3" placeholder="What should the team consider?"></textarea></label>
        <label>Preferred option (optional)<input id="opPref"></label>
        <button data-action="submit-opinion" ${goalAttrs}>Save comment</button>
      </div></div>` : ''}`;

  const forms = `<div class="grid2 section-block">
    ${review ? `<section class="card"><h2>Record a decision</h2>
      <div class="form-stack">
        <label>Decision<input id="decSummary" placeholder="What did the team choose?"></label>
        <label>Rationale<textarea id="decRationale" rows="2" placeholder="Why did you choose it?"></textarea></label>
        <label>Accepted constraints<textarea id="decConstraints" rows="2" placeholder="One per line"></textarea></label>
        <label>Rejected options<textarea id="decRejected" rows="2" placeholder="One per line"></textarea></label>
        <label>Goal status<select id="decStatus">
          <option value="">Keep current status</option><option value="CONVERGED">Converged</option><option value="CLOSED">Closed</option>
        </select></label>
        <button data-action="submit-decision" ${goalAttrs}>Record decision</button>
      </div></section>` : ''}
    ${can('agent:write') ? `<section class="card"><h2>Import a meeting transcript</h2>
      <p class="sub">Paste WebVTT, SRT or speaker notes. The Hub scrubs the transcript and prepares a draft for review.</p>
      <div class="form-stack">
        <label>Transcript<textarea id="transcriptText" rows="6" placeholder="Alex: Keep latency under 50 ms."></textarea></label>
        <label>Meeting reference (optional)<input id="transcriptRef" placeholder="Meeting link or ID"></label>
        <button class="secondary" data-action="ingest-transcript" ${goalAttrs}>Create draft</button>
      </div></section>` : ''}
    </div>`;
  const actions = `${pending ? '<button class="text-btn section-block" data-action="switch-tab" data-tab="overview">Review drafts alongside proposals</button>' : ''}${forms}
    ${section('Decision history',recorded || '<p class="sub">No confirmed decisions yet.</p>')}`;
  const acl = `<section class="card section-block">
    <h2>Who can see this goal?</h2>
    <p class="sub">${editAccess ? 'Choose who can read the goal and its proposals.' : 'Only the owner or an administrator can change access.'}</p>
    <div class="form-stack">
      <label>Visibility<select id="aclVisibility" ${editAccess ? '' : 'disabled'}>
        ${Object.entries(visibility).map(([key,name]) => `<option value="${key}" ${vis === key ? 'selected' : ''}>${name}</option>`).join('')}
      </select></label>
      <label>People and groups <span class="sub">· Used for selected access only</span>
        <input id="aclPrincipals" value="${esc(d.goal_acl_principals.join(', '))}" placeholder="user:jordan, group:payments" ${editAccess ? '' : 'disabled'}>
      </label>
      ${editAccess ? `<button data-action="update-acl" ${goalAttrs}>Save access</button>` : ''}
    </div>
  </section>`;
  const timeline = buildTimelineItems(d,lastGrantsData,lastGoalEvents);
  const activity = `<section class="section-block">
    <div class="section-head"><h2>Activity</h2>
      <button class="secondary" data-action="toggle-timeline-order">${timelineNewestFirst ? 'Newest first' : 'Oldest first'}</button>
    </div>
    <div class="card activity-rail">${timeline.map(it => `<div class="activity-item">
      <span class="activity-dot ${esc(it.dotCls)}"></span>
      <div class="activity-meta"><span class="badge ${esc(it.badgeCls)}">${esc(label(it.kind))}</span>
        <span>@${esc(it.informant)}${it.agent ? ' · ' + esc(it.agent) : ''}</span>
        <span class="time-pill" title="${esc(it.ts)}">${esc(fmtDateTime(it.ts))}</span>
      </div>
      <p>${esc(it.title)}</p>${it.detail ? `<div class="sub">${esc(it.detail)}</div>` : ''}
    </div>`).join('') || '<p class="sub">No activity yet.</p>'}</div>
  </section>`;

  const tabs = [
    ['overview','compare',d.proposals.length,comparison],
    ['discussion','comments',d.human_opinions.length + disputed.length,discussion],
    ['timeline','time',0,activity],
    ['actions','decision',d.pending_decisions.length,actions],
    ['acl','lock',0,acl]
  ];
  panel.innerHTML = `
    <div class="doc-title-row"><h1 class="doc-title">${title}</h1>${statusBadge(d.goal_status)}
      ${reopen ? `<button class="secondary" data-action="reopen-goal" ${goalAttrs}>Reopen Goal</button>` : ''}
    </div>
    ${match?.summary && match.summary !== d.goal_title ? `<p class="summary">${esc(match.summary)}</p>` : ''}
    <div class="props-bar">
      <span class="meta-pair"><span class="avatar-mini">${initial(owner)}</span> @${esc(owner)}</span>
      <span class="meta-pair">${icon('time')} Updated ${stamp(d.goal_updated_at)}</span>
      <span class="meta-pair visibility">${icon('lock')} ${esc(visibility[vis])}</span>
      <button class="text-btn" data-action="toggle-meta" aria-expanded="false" aria-controls="metaDetails">Details ${icon('down')}</button>
    </div>
    <div class="meta-details sub" id="metaDetails" hidden>
      <div>Visibility · ${esc(visibility[vis])}</div>
      <div>${esc(d.goal_id)} · Revision ${esc(d.goal_revision)} · ${esc(d.goal_origin_node)} · ${esc(d.goal_owner_agent)}</div>
      <div>Created ${esc(fmtDateTime(d.goal_created_at))} · Updated ${esc(fmtDateTime(d.goal_updated_at))}${d.goal_ttl_expires_at ? ' · Expires ' + esc(fmtDateTime(d.goal_ttl_expires_at)) : ''}</div>
      <div>${esc(d.goal_external_ref)} ${esc(match?.domain_tags.join(' · '))}</div>
    </div>
    <nav class="tab-strip" aria-label="Goal sections">
      ${tabs.map(([id,symbol,count]) => `<button class="tab-btn" data-action="switch-tab" data-tab="${id}" aria-controls="tab-${id}">${icon(symbol)} ${tabNames[id]}${count ? `<span class="tab-count">${count}</span>` : ''}</button>`).join('')}
    </nav>
    ${tabs.map(([id,,,body]) => `<div id="tab-${id}" class="tab-body" hidden>${body}</div>`).join('')}`;
  showTab(activeTab);
}

function showTab(name) {
  activeTab = name;
  panel.querySelectorAll('.tab-btn').forEach(btn => {
    const active = btn.dataset.tab === name;
    btn.classList.toggle('active',active);
    btn.setAttribute('aria-current',String(active));
    document.getElementById(btn.getAttribute('aria-controls')).hidden = !active;
  });
}


function drawer(open) {
  open = open && mobile.matches;
  sidebar.classList.toggle('open', open);
  document.querySelector('.shade').hidden = !open;
  menuBtn.setAttribute('aria-expanded', String(open));
  workspace.inert = open;
  document.querySelector('.topbar').inert = open;
  if (open) searchEl.focus();
  else if (mobile.matches && sidebar.contains(document.activeElement)) menuBtn.focus();
}

function home() {
  selectedGoalId = null;
  detailRequest++;
  lastGoalDetail = null;
  lastGrantsData = {grants:[]};
  lastGoalEvents = [];
  panel.replaceChildren();
  panel.hidden = true;
  homePanel.hidden = false;
  headerBreadcrumb.textContent = 'Review inbox';
  document.title = 'Review inbox · AgentConnect';
  workspace.scrollTop = 0;
  renderGoalTree();
  renderHome();
}

async function selectGoal(goalId, opts = {}) {
  const request = ++detailRequest;
  const changing = goalId !== selectedGoalId;
  selectedGoalId = goalId;
  if (changing) {
    activeTab = 'overview';
    lastGoalDetail = null;
    homePanel.hidden = true;
    homePanel.replaceChildren();
    panel.hidden = false;
    panel.innerHTML = '<p class="sub" role="status">Loading goal…</p>';
    headerBreadcrumb.textContent = '';
    workspace.scrollTop = 0;
  }
  try {
    const [d,grantsData,eventsData] = await Promise.all([
      apiJson('/api/v1/goals/' + encodeURIComponent(goalId) + '/diff', {headers:headers()}),
      apiJson('/api/v1/grants?goal_id=' + encodeURIComponent(goalId), {headers:headers()}).catch(() => ({grants:[]})),
      apiJson('/api/v1/events?limit=50&mark_delivered=false', {headers:headers()}).catch(() => ({events:[]}))
    ]);
    if (request !== detailRequest) return;
    if (opts.silent && (_hasUnsavedDetailDraft() || panel.querySelector('details[open], #metaDetails:not([hidden])'))) return;
    lastGoalDetail = d;
    lastGrantsData = grantsData;
    lastGoalEvents = eventsData.events || [];
    const focus = panel.contains(document.activeElement) ? document.activeElement : null;
    renderGoalDetail();
    if (focus?.classList.contains('tab-btn')) panel.querySelector('.tab-btn.active').focus({preventScroll:true});
    if (!opts.silent) renderGoalTree();
  } catch (err) {
    if (request !== detailRequest) return;
    if (err.status === 401) {
      resetAccount();
      authStatus.textContent = err.message;
    } else if (lastGoalDetail && ![403,404].includes(err.status)) {
      authStatus.textContent = err.message;
    } else {
      lastGoalDetail = null;
      headerBreadcrumb.textContent = '';
      document.title = 'AgentConnect';
      panel.innerHTML = `<div class="error">${esc(err.message)}</div>`;
    }
  }
}

async function loadConnectorsAndHealth() {
  if (!connectorsPanel.open) return;
  const body = document.getElementById('connectorBody');
  const version = accountVersion;
  try {
    const [status,clients,sessions] = await Promise.all([
      apiJson('/api/v1/integrations/status', {headers:headers()}),
      apiJson('/api/v1/oauth/clients', {headers:headers()}).catch(err => ({error:err.message, clients:[]})),
      apiJson('/api/v1/oauth/sessions', {headers:headers()}).catch(err => ({error:err.message, sessions:[]}))
    ]);
    if (version !== accountVersion || !connectorsPanel.open) return;
    const ch = status.channels || {};
    const ob = status.outbox || {};
    const channels = {
      [status.sso_provider ? 'SSO · ' + status.sso_provider : 'SSO']:status.sso_enabled,
      Slack:ch.slack_outbound || ch.slack_inbound, Teams:ch.teams_outbound,
      Discord:ch.discord_outbound, GitHub:ch.github_inbound
    };
    const apps = clients.clients.map(c => `<div class="timeline-row">
      <div><strong>${esc(c.client_name || 'OAuth app')}</strong> <span class="sub">· ${esc(c.active_sessions)} active sessions</span>
        <details><summary>Client details</summary><code>${esc(c.client_id)}</code>
        <div class="sub">${(c.redirect_uris || []).map(esc).join('<br>')}</div></details>
      </div>
      <button class="danger" data-action="revoke-oauth-client" data-client-id="${esc(c.client_id)}">Revoke client</button>
    </div>`).join('');
    const active = sessions.sessions.map(s => `<div class="timeline-row">
      <div><strong>${esc(s.agent_id || 'Agent')}</strong> <span class="sub">· @${esc(s.user_id)}</span>
        <details><summary>Session details</summary><div class="sub">${esc((s.scopes || []).join(', '))}</div>
          <code>Session ${esc(s.session_id)}<br>Client ${esc(s.client_id)}</code></details>
      </div>
      <button class="danger" data-action="revoke-oauth-session" data-session-id="${esc(s.session_id)}">Revoke session</button>
    </div>`).join('');
    body.innerHTML = `<div class="chips">${Object.entries(channels).map(([name,on]) =>
      `<span class="badge ${on ? 'b-human' : ''}">${esc(name)} · ${on ? 'On' : 'Off'}</span>`).join('')}</div>
      <p class="sub">Webhook queue · ${esc(ob.PENDING || 0)} pending · ${esc(ob.DELIVERED || 0)} delivered · ${esc(ob.DEAD_LETTER || 0)} failed</p>
      ${section('Connected apps',apps || esc(clients.error || 'No registered OAuth apps.'))}
      ${section('Active sessions',active || esc(sessions.error || 'No active sessions.'))}`;
  } catch (err) {
    if (version === accountVersion) body.textContent = err.message;
  }
}

function setLive(enabled) {
  clearInterval(autoRefreshTimer);
  autoRefreshTimer = enabled ? setInterval(refreshDashboard,5000) : null;
  autoRefreshBtn.setAttribute('aria-pressed',String(enabled));
}

let searchTimer;
function resetAccount() {
  accountVersion++;
  goalListRequest++;
  clearTimeout(searchTimer);
  setLive(false);
  drawer(false);
  closeSettingsMenu();
  connectionDrawer.close();
  connectorsPanel.close();
  session = {};
  sessionStorage.removeItem('ac_token');
  confirmedToken = tokenEl.value = '';
  sessionBadge.textContent = '';
  settingsBtn.title = 'Settings';
  document.getElementById('loading').hidden = true;
  document.getElementById('accountName').textContent = '';
  document.getElementById('connectorBody').replaceChildren();
  document.getElementById('connectionDrawerBody').replaceChildren();
  lastGoals = [];
  reviews = [];
  collapsedGroups = {};
  searchEl.value = statusFilterEl.value = '';
  app.hidden = true;
  inlineAuthGroup.hidden = false;
  home();
}

async function connectAndReload(token) {
  resetAccount();
  const version = accountVersion;
  confirmedToken = token.trim();
  authStatus.textContent = '';
  inlineAuthGroup.hidden = true;
  document.getElementById('loading').hidden = false;
  try {
    const info = await apiJson('/api/v1/auth/session', {headers:headers()});
    if (version !== accountVersion) return;
    session = info;
    ssoLoginLink.hidden = !info.sso_enabled;
    if (!info.authenticated) {
      if (confirmedToken) await apiJson('/api/v1/goals?limit=1',{headers:headers()});
      return;
    }
    if (confirmedToken) sessionStorage.setItem('ac_token',confirmedToken);
    document.getElementById('loading').hidden = true;
    app.hidden = false;
    document.getElementById('accountName').textContent = '@' + info.user_id;
    sessionBadge.textContent = Array.from(info.user_id)[0].toUpperCase();
    settingsBtn.title = 'Settings for @' + info.user_id;
    logoutBtn.hidden = info.auth_method === 'dev_http';
    await loadGoals();
    if (version !== accountVersion) return;
    const goal = new URLSearchParams(location.search).get('goal');
    if (goal) await selectGoal(goal);
  } catch (err) {
    if (version === accountVersion) authStatus.textContent = err.message;
  } finally {
    if (version === accountVersion) {
      document.getElementById('loading').hidden = true;
      inlineAuthGroup.hidden = !app.hidden;
    }
  }
}

async function refreshDashboard() {
  const version = accountVersion;
  await loadGoals();
  if (version === accountVersion && selectedGoalId) await selectGoal(selectedGoalId,{silent:true});
}

function navigate(goalId) {
  drawer(false);
  const url = new URL(location.href);
  if (goalId) url.searchParams.set('goal',goalId);
  else url.searchParams.delete('goal');
  history.replaceState(null,'',url);
  if (!goalId) home();
  else if (goalId !== selectedGoalId || !lastGoalDetail) selectGoal(goalId);
}

document.getElementById('loginForm').addEventListener('submit', ev => {
  ev.preventDefault();
  connectAndReload(tokenEl.value);
});
document.getElementById('refreshBtn').addEventListener('click',refreshDashboard);
menuBtn.addEventListener('click',() => drawer(true));
document.getElementById('closeMenu').addEventListener('click',() => drawer(false));
document.querySelector('.shade').addEventListener('click',() => drawer(false));
mobile.addEventListener('change',() => drawer(false));
settingsBtn.addEventListener('click',() => {
  settingsMenu.hidden = !settingsMenu.hidden;
  settingsBtn.setAttribute('aria-expanded',String(!settingsMenu.hidden));
});
document.addEventListener('click', ev => {
  if (!settingsWrap.contains(ev.target)) closeSettingsMenu();
});
document.addEventListener('keydown', ev => {
  if (ev.key !== 'Escape') return;
  if (!settingsMenu.hidden) {
    closeSettingsMenu();
    settingsBtn.focus();
  }
  if (sidebar.classList.contains('open')) drawer(false);
});
autoRefreshBtn.addEventListener('click',() => setLive(!autoRefreshTimer));
toggleConnectorsBtn.addEventListener('click',() => {
  closeSettingsMenu();
  settingsBtn.focus();
  document.getElementById('connectorBody').textContent = 'Loading connections…';
  connectorsPanel.showModal();
  loadConnectorsAndHealth();
});
logoutBtn.addEventListener('click',async () => {
  closeSettingsMenu();
  try {
    await apiJson('/api/v1/auth/logout',{method:'POST',headers:headers(),body:'{}'});
    resetAccount();
    history.replaceState(null,'',location.pathname);
  } catch (err) {
    authStatus.textContent = 'Could not sign out. ' + err.message;
  }
});
searchEl.addEventListener('input', () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(loadGoals,220);
});
statusFilterEl.addEventListener('change',loadGoals);

document.body.addEventListener('click', async ev => {
  const target = ev.target.closest('[data-action]');
  if (!target) return;
  const action = target.dataset.action;
  if (action === 'home') return navigate(null);
  if (action === 'select-goal') return navigate(target.dataset.goalId);
  if (action === 'switch-tab') {
    showTab(target.dataset.tab);
    if (!target.classList.contains('tab-btn')) panel.querySelector('.tab-btn.active').focus();
    return;
  }
  if (action === 'toggle-meta') {
    const meta = document.getElementById('metaDetails');
    meta.hidden = !meta.hidden;
    target.setAttribute('aria-expanded',String(!meta.hidden));
    return;
  }
  if (action === 'set-grouping') {
    groupingMode = target.dataset.group;
    updateGroupingControls();
    renderGoalTree();
    return;
  }
  if (action === 'toggle-group') {
    const key = target.dataset.groupKey;
    collapsedGroups[key] = !collapsedGroups[key];
    renderGoalTree();
    return;
  }
  if (action === 'toggle-timeline-order') {
    timelineNewestFirst = !timelineNewestFirst;
    target.textContent = timelineNewestFirst ? 'Newest first' : 'Oldest first';
    const rail = panel.querySelector('.activity-rail');
    rail.replaceChildren(...Array.from(rail.children).reverse());
    return;
  }
  if (action === 'toggle-connection-drawer') {
    closeSettingsMenu();
    if (connectionDrawer.open) return connectionDrawer.close();
    syncConnectionDrawer();
    settingsBtn.focus();
    connectionDrawer.showModal();
    return;
  }
  if (action === 'close-connectors') return connectorsPanel.close();
  if (action === 'apply-drawer-token') {
    const field = document.getElementById('drawerTokenInput');
    if (field.value.trim()) await connectAndReload(field.value);
    else field.focus();
    return;
  }
  if (action === 'clear-drawer-token') return connectAndReload('');
  if (action.startsWith('revoke-oauth-') && !confirm(action === 'revoke-oauth-client' ? 'Revoke this app and its sessions?' : 'Revoke this session?')) return;
  const version = accountVersion;
  const goal = selectedGoalId;
  authStatus.textContent = '';

  target.disabled = true;
  try {
    if (action === 'confirm-artifact') {
      await apiJson('/api/v1/artifacts/' + encodeURIComponent(target.dataset.artifactId) + '/confirm', {
        method: 'POST', headers: headers(),
        body: JSON.stringify({ target_state: 'HUMAN_CONFIRMED', expected_revision: Number(target.dataset.revision) })
      });
    } else if (action === 'ack-critique') {
      await apiJson('/api/v1/critiques/' + encodeURIComponent(target.dataset.critiqueId) + '/acknowledge', {
        method: 'POST', headers: headers(), body: '{}'
      });
    } else if (action === 'confirm-decision') {
      const approve = target.dataset.approve === 'true';
      const converge = document.getElementById('converge_' + target.dataset.decisionId).checked;
      await apiJson('/api/v1/decisions/' + encodeURIComponent(target.dataset.decisionId) + '/confirm', {
        method: 'POST', headers: headers(),
        body: JSON.stringify({ approve, new_goal_status: approve && converge ? 'CONVERGED' : null })
      });
    } else if (action === 'resolve-grant') {
      const gid = target.dataset.grantId;
      const extractEl = document.getElementById('grantExtract_' + gid);
      await apiJson('/api/v1/grants/' + encodeURIComponent(gid) + '/resolve', {
        method: 'POST', headers: headers(),
        body: JSON.stringify({ approve: target.dataset.approve === 'true', response_extract: extractEl ? extractEl.value.trim() : null })
      });
    } else if (action === 'reopen-goal') {
      await apiJson('/api/v1/goals/' + encodeURIComponent(target.dataset.goalId) + '/reopen', {
        method: 'POST', headers: headers(),
        body: JSON.stringify({ reason: 'Reopened via Control Dashboard', expected_revision: Number(target.dataset.revision) })
      });
    } else if (action === 'update-acl') {
      const vis = document.getElementById('aclVisibility').value;
      const acls = document.getElementById('aclPrincipals').value.split(',').map(s => s.trim()).filter(Boolean);
      await apiJson('/api/v1/goals/' + encodeURIComponent(target.dataset.goalId) + '/acl', {
        method: 'POST', headers: headers(),
        body: JSON.stringify({ visibility: vis, acl_principals: acls, expected_revision: Number(target.dataset.revision) })
      });
    } else if (action === 'revoke-oauth-client') {
      await apiJson('/api/v1/oauth/clients/' + encodeURIComponent(target.dataset.clientId), {
        method: 'DELETE', headers: headers()
      });
      return await loadConnectorsAndHealth();
    } else if (action === 'revoke-oauth-session') {
      await apiJson('/api/v1/oauth/sessions/' + encodeURIComponent(target.dataset.sessionId), {
        method: 'DELETE', headers: headers()
      });
      return await loadConnectorsAndHealth();
    } else if (action === 'submit-opinion') {
      const op = document.getElementById('opText').value.trim();
      const pref = document.getElementById('opPref').value.trim() || null;
      if (!op) throw new Error('Opinion text is required');
      await apiJson('/api/v1/goals/' + encodeURIComponent(target.dataset.goalId) + '/opinions', {
        method: 'POST', headers: headers(),
        body: JSON.stringify({ opinion: op, preferred_option: pref })
      });
    } else if (action === 'submit-decision') {
      const summary = document.getElementById('decSummary').value.trim();
      const rationale = document.getElementById('decRationale').value.trim();
      const constraints = document.getElementById('decConstraints').value.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
      const rejected = document.getElementById('decRejected').value.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
      const statusVal = document.getElementById('decStatus').value || null;
      if (!summary || !rationale) throw new Error('Decision summary and rationale are required');
      await apiJson('/api/v1/goals/' + encodeURIComponent(target.dataset.goalId) + '/decisions', {
        method: 'POST', headers: headers(),
        body: JSON.stringify({
          decision_summary: summary,
          rationale: rationale,
          accepted_constraints: constraints,
          rejected_options: rejected,
          new_goal_status: statusVal,
          expected_revision: Number(target.dataset.revision)
        })
      });
    } else if (action === 'ingest-transcript') {
      const txt = document.getElementById('transcriptText').value.trim();
      const refVal = document.getElementById('transcriptRef').value.trim() || null;
      if (!txt) throw new Error('Transcript text is required');
      await apiJson('/api/v1/goals/' + encodeURIComponent(target.dataset.goalId) + '/transcript', {
        method: 'POST', headers: headers(),
        body: JSON.stringify({
          transcript_text: txt,
          external_ref: refVal,
          expected_revision: Number(target.dataset.revision)
        })
      });
    }

    if (version !== accountVersion || selectedGoalId !== goal) return;
    if (['submit-decision','ingest-transcript'].includes(action)) activeTab = 'overview';
    const inputs = [...panel.querySelectorAll('input,select,textarea')].filter(el =>
      !target.closest('.form-stack,.approval-card')?.contains(el) &&
      (el.type === 'checkbox' ? el.checked !== el.defaultChecked :
        el.value !== (el.tagName === 'SELECT' ? el.querySelector('option[selected]')?.value || '' : el.defaultValue))
    );
    await Promise.all([loadGoals(),selectGoal(goal)]);
    if (version !== accountVersion || selectedGoalId !== goal) return;
    for (const old of inputs) {
      const input = document.getElementById(old.id);
      if (input && !input.disabled) {
        if (old.type === 'checkbox') input.checked = old.checked;
        else input.value = old.value;
      }
    }
    if (action === 'ingest-transcript' || action === 'submit-decision') {
      panel.querySelector('.approval-card')?.scrollIntoView({block:'nearest'});
    }
  } catch (err) {
    if (err.status === 401 && version === accountVersion) resetAccount();
    if (connectorsPanel.open) alert(err.message);
    else authStatus.textContent = err.message;
  } finally {
    target.disabled = false;
  }
});

updateGroupingControls();
connectAndReload(confirmedToken);
