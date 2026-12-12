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
let groupingMode = 'owner';
let collapsedGroups = {};
let lastGoals = [];
let goalListRequest = 0;
let lastGoalDetail = null;
let lastGrantsData = { grants: [] };
let lastGoalEvents = [];
let timelineNewestFirst = true;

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
      'Opened Goal: ' + d.goal_title,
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
      p.human_opinion ? ('Stance: ' + p.human_opinion) : ((p.constraints || []).length + ' constraint(s)')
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
      isRejectedDecision ? 'Decision Rejected' : String(ev.event_type || 'SYSTEM_EVENT').replace(/_/g, ' '),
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
  const t = tokenEl.value.trim();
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
  const map = {
    owner: ['segOwner', 'grpCheckOwner'],
    tag: ['segTag', 'grpCheckTag'],
    flat: ['segFlat', 'grpCheckFlat']
  };
  Object.entries(map).forEach(([mode, [segId, chkId]]) => {
    const seg = document.getElementById(segId);
    const chk = document.getElementById(chkId);
    if (seg) seg.classList.toggle('active', groupingMode === mode);
    if (chk) chk.textContent = groupingMode === mode ? 'Active' : '';
  });
}

function syncConnectionDrawer() {
  if (!connectionDrawer || connectionDrawer.hidden) return;
  const body = document.getElementById('connectionDrawerBody');
  if (!body) return;
  const tok = tokenEl.value.trim();
  body.innerHTML = `
    <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
      <input id="drawerTokenInput" type="password" value="${esc(tok)}" placeholder="Bearer JWT..." style="flex:1;min-width:240px;" />
      <button type="button" data-action="apply-drawer-token">Connect</button>
      ${tok ? '<button type="button" class="secondary" data-action="clear-drawer-token">Disconnect</button>' : ''}
    </div>
  `;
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

function renderGoalRow(g, indentChild) {
  const isActive = selectedGoalId === g.goal_id;
  const tags = (g.domain_tags || []).slice(0, 3).map(t => `<span class="mini-tag">#${esc(t)}</span>`).join('');
  let outlineHtml = '';
  if (isActive && lastGoalDetail && lastGoalDetail.goal_id === g.goal_id) {
    const propCount = (lastGoalDetail.proposals || []).length;
    const discCount = (lastGoalDetail.human_opinions || []).length + (lastGoalDetail.disputed_critiques || []).length;
    const decCount = (lastGoalDetail.latest_decisions || []).length + (lastGoalDetail.pending_decisions || []).length;
    const tlCount = buildTimelineItems(lastGoalDetail, lastGrantsData, lastGoalEvents).length;
    outlineHtml = `
      <div class="tree-outline">
        <button type="button" class="outline-node ${activeTab === 'overview' ? 'active' : ''}" data-action="switch-tab" data-tab="overview">
          <span>Overview &amp; Diff</span>
          <span class="num">${esc(propCount)}</span>
        </button>
        <button type="button" class="outline-node ${activeTab === 'discussion' ? 'active' : ''}" data-action="switch-tab" data-tab="discussion">
          <span>Comments &amp; Stances</span>
          <span class="num">${esc(discCount)}</span>
        </button>
        <button type="button" class="outline-node ${activeTab === 'timeline' ? 'active' : ''}" data-action="switch-tab" data-tab="timeline">
          <span>Timeline</span>
          <span class="num">${esc(tlCount)}</span>
        </button>
        <button type="button" class="outline-node ${activeTab === 'actions' ? 'active' : ''}" data-action="switch-tab" data-tab="actions">
          <span>Decisions &amp; Notes</span>
          <span class="num">${esc(decCount)}</span>
        </button>
        <button type="button" class="outline-node ${activeTab === 'acl' ? 'active' : ''}" data-action="switch-tab" data-tab="acl">
          <span>Access (${esc(lastGoalDetail.goal_visibility || 'TEAM_PUBLIC')})</span>
        </button>
      </div>`;
  }
  const relTime = fmtRelative(g.updated_at);
  return `
    <button type="button" class="goal-item ${isActive ? 'active' : ''}" data-action="select-goal" data-goal-id="${esc(g.goal_id)}" aria-current="${isActive}">
      <span class="goal-row-top">
        <span class="state-dot ${statusDotClass(g.status)}" title="${esc(g.status)}"></span>
        <span class="goal-title">${esc(g.title)}</span>
      </span>
      <span class="goal-meta-line">
        <span>${indentChild ? esc(g.status) : ('@' + esc(g.owner_user))}</span>
        <span>·</span>
        <span class="num">r${esc(g.revision)}</span>
        ${relTime ? `<span>·</span><span title="${esc(g.updated_at)}" class="num">${esc(relTime)}</span>` : ''}
        ${tags}
      </span>
    </button>
    ${outlineHtml}
  `;
}

function renderGoalTree() {
  const list = document.getElementById('goalList');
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
    return '<div class="sub" style="padding:12px;">No matching goals yet.</div>';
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
        <button type="button" class="tree-group-head" data-action="toggle-group" data-group-key="${esc(groupKey)}">
          <span class="avatar-mini">${esc(glyph)}</span>
          <span>${esc(groupKey)}</span>
          <span class="group-count num">${collapsed ? '▸ ' : '▾ '}${esc(items.length)}</span>
        </button>
        ${collapsed ? '' : `<div class="tree-children">${items.map(g => renderGoalRow(g, groupingMode === 'owner')).join('')}</div>`}
      </div>
    `;
  }).join('');
}

async function loadGoals() {
  const request = ++goalListRequest;
  const statusEl = document.getElementById('authStatus');
  statusEl.textContent = '';
  const list = document.getElementById('goalList');
  try {
    const q = searchEl ? searchEl.value.trim() : '';
    const params = new URLSearchParams();
    if (q) params.set('q', q);
    if (statusFilterEl.value) params.set('status', statusFilterEl.value);
    const qs = params.toString();
    const data = await apiJson('/api/v1/goals' + (qs ? '?' + qs : ''), { headers: headers() });
    if (request !== goalListRequest) return;
    lastGoals = data.goals || [];
    renderGoalTree();
  } catch (err) {
    if (request !== goalListRequest) return;
    lastGoals = [];
    list.replaceChildren();
    if (!tokenEl.value.trim() && String(err.message || '').toLowerCase().includes('bearer')) {
      list.innerHTML = '<div class="sub" style="padding:12px;">Paste your Human Dashboard Token above and click Connect.</div>';
    } else {
      statusEl.textContent = err.message;
    }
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

function renderGoalDetail() {
  const panel = document.getElementById('detailPanel');
  const d = lastGoalDetail;
  if (!d) return;

  const grantsData = lastGrantsData || { grants: [] };
  const aclVis = d.goal_visibility || 'TEAM_PUBLIC';
  const aclCsv = (d.goal_acl_principals || []).join(', ');
  const reopenBtn = ['CLOSED', 'CONVERGED', 'STALE'].includes(d.goal_status)
    ? `<button type="button" class="secondary" data-action="reopen-goal" data-goal-id="${esc(d.goal_id)}" data-revision="${esc(d.goal_revision)}">Reopen Goal</button>`
    : '';

  if (headerBreadcrumb) {
    headerBreadcrumb.textContent = d.goal_title + ' · rev ' + d.goal_revision;
  }

  const conflictsHtml = d.potential_conflicts.length
    ? d.potential_conflicts.map(c => `<div class="conflict-strip">${esc(c)}</div>`).join('')
    : '<div class="sub">No constraint conflicts detected across contributors.</div>';

  const summaryMatch = lastGoals.find(x => x.goal_id === d.goal_id) || {};
  const ownerUser = d.goal_owner_user || summaryMatch.owner_user || 'owner';
  const ownerAgent = d.goal_owner_agent || summaryMatch.owner_agent || '';
  const updatedIso = d.goal_updated_at || summaryMatch.updated_at || '';

  const proposalsHtml = d.proposals.map(p => {
    const vClass = p.verification_state === 'HUMAN_CONFIRMED'
      ? 'b-human'
      : (p.verification_state === 'CI_VERIFIED' ? 'b-ci' : 'b-hyp');
    const pubAt = fmtDateTime(p.created_at);
    const pubRel = fmtRelative(p.created_at);
    return `
      <div class="proposal-col">
        <div class="proposal-head">
          <div style="min-width:0;">
            <strong>@${esc(p.author_user)}</strong>
            <div class="sub" style="font-size:12px;">${esc(p.author_agent)} · ${esc(p.artifact_id)}</div>
            ${p.created_at ? `<div class="time-pill" title="${esc(p.created_at)}">Published ${esc(pubAt)}${pubRel ? (' (' + esc(pubRel) + ')') : ''}</div>` : ''}
            ${p.confirmed_by ? `<div class="time-pill" title="${esc(p.confirmed_at || '')}">Confirmed by @${esc(p.confirmed_by)}${p.confirmed_at ? (' · ' + esc(fmtDateTime(p.confirmed_at))) : ''}</div>` : ''}
          </div>
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;justify-content:flex-end;flex-shrink:0;">
            <span class="badge ${vClass}">${esc(p.verification_state)}</span>
            ${p.verification_state === 'AGENT_HYPOTHESIS' ? `<button type="button" style="padding:6px 11px;font-size:12px;" data-action="confirm-artifact" data-artifact-id="${esc(p.artifact_id)}" data-revision="${esc(p.revision)}">Confirm as Human</button>` : ''}
          </div>
        </div>
        ${p.proposed_option ? `<p style="font-size:14px;font-weight:500;color:var(--color-obsidian);margin-bottom:8px;">${esc(p.proposed_option)}</p>` : ''}
        ${p.human_opinion ? `<div class="opinion-quote"><strong>Relayed Stance:</strong> ${esc(p.human_opinion)}</div>` : ''}
        <div class="proposal-subblock">
          <div class="muted-label">Constraints</div>
          <ul>${(p.constraints || []).map(x => `<li>${esc(x)}</li>`).join('') || '<li>None specified</li>'}</ul>
        </div>
        ${(p.assumptions || []).length ? `<div class="proposal-subblock"><div class="muted-label">Assumptions</div><ul>${p.assumptions.map(x => `<li>${esc(x)}</li>`).join('')}</ul></div>` : ''}
        ${(p.evidence_refs || []).length ? `<div class="proposal-subblock"><div class="muted-label">Evidence</div><div style="display:flex;flex-wrap:wrap;gap:6px;">${p.evidence_refs.map(x => `<code>${esc(x)}</code>`).join('')}</div></div>` : ''}
        ${(p.open_questions || []).length ? `<div class="proposal-subblock"><div class="muted-label">Open Questions</div><ul>${p.open_questions.map(x => `<li>${esc(x)}</li>`).join('')}</ul></div>` : ''}
      </div>`;
  }).join('');

  const disputedCount = (d.disputed_critiques || []).length;
  const pendingDecisionsHtml = (d.pending_decisions || []).map(dec => `
    <div class="approval-card">
      <div class="comment-head">
        <span class="badge b-stale">PENDING_HUMAN DRAFT</span>
        <span class="informant-pill">@${esc(dec.decided_by)} · ${esc(dec.proposed_by_agent || 'agent')}</span>
        ${dec.created_at ? `<span class="time-pill" title="${esc(dec.created_at)}">${esc(fmtDateTime(dec.created_at))} (${esc(fmtRelative(dec.created_at))})</span>` : ''}
      </div>
      <p style="font-size:14.5px;font-weight:600;color:var(--color-obsidian);margin:6px 0 4px;">${esc(dec.decision_summary)}</p>
      <div class="sub">${esc(dec.rationale)}</div>
      ${(dec.accepted_constraints || []).length ? `<div style="margin-top:10px;"><div class="muted-label">Accepted Constraints</div><ul>${dec.accepted_constraints.map(x => `<li>${esc(x)}</li>`).join('')}</ul></div>` : ''}
      ${(dec.rejected_options || []).length ? `<div style="margin-top:8px;"><div class="muted-label">Rejected Options</div><ul>${dec.rejected_options.map(x => `<li>${esc(x)}</li>`).join('')}</ul></div>` : ''}
      ${Object.keys(dec.resolved_questions || {}).length ? `<div style="margin-top:8px;"><div class="muted-label">Resolved Questions</div><ul>${Object.entries(dec.resolved_questions).map(([k, v]) => `<li>${esc(k)}: ${esc(v)}</li>`).join('')}</ul></div>` : ''}
      ${disputedCount ? `<div class="badge b-conflict" style="margin-top:8px;">Warning: ${esc(disputedCount)} disputed critique(s) will be acknowledged on Confirm</div>` : ''}
      <div style="margin-top:12px;display:flex;gap:12px;align-items:center;flex-wrap:wrap;">
        <label style="display:flex;gap:6px;align-items:center;cursor:pointer;">
          <input type="checkbox" id="converge_${esc(dec.decision_id)}" style="width:auto;margin:0;" />
          Also mark goal converged
        </label>
        <button type="button" data-action="confirm-decision" data-decision-id="${esc(dec.decision_id)}" data-approve="true">Confirm Decision</button>
        <button type="button" class="danger" data-action="confirm-decision" data-decision-id="${esc(dec.decision_id)}" data-approve="false">Reject</button>
      </div>
    </div>
  `).join('');

  const pendingGrants = (grantsData.grants || []).filter(g => g.status === 'PENDING_CONSENT');
  const grantsHtml = pendingGrants.map(g => `
    <div class="approval-card">
      <div class="comment-head">
        <span class="badge b-stale">CLARIFICATION GRANT</span>
        <span class="informant-pill">@${esc(g.requester_user)} (${esc(g.requester_agent || 'agent')}) → @${esc(g.granter_user)}</span>
        ${g.created_at ? `<span class="time-pill" title="${esc(g.created_at)}">${esc(fmtDateTime(g.created_at))}</span>` : ''}
      </div>
      <p>${esc(g.question)}</p>
      <div class="sub">Reason: ${esc(g.reason)}${g.expires_at ? (' · Expires ' + esc(fmtDateTime(g.expires_at))) : ''}</div>
      <div style="display:flex;gap:8px;margin-top:10px;">
        <input id="grantExtract_${esc(g.grant_id)}" placeholder="Sanitized clarification snippet" style="flex:1;" />
        <button type="button" data-action="resolve-grant" data-grant-id="${esc(g.grant_id)}" data-approve="true">Approve</button>
        <button type="button" class="danger" data-action="resolve-grant" data-grant-id="${esc(g.grant_id)}" data-approve="false">Deny</button>
      </div>
    </div>
  `).join('');

  const decisionsHtml = d.latest_decisions.map(dec => `
    <div class="timeline-row">
      <div class="comment-head">
        <span class="badge b-human">HUMAN_CONFIRMED DECISION</span>
        <span class="informant-pill">@${esc(dec.decided_by)}${dec.proposed_by_agent ? (' via ' + esc(dec.proposed_by_agent)) : ''}</span>
        <span class="time-pill" title="${esc(dec.confirmed_at || dec.created_at || '')}">rev ${esc(dec.goal_revision)} · ${esc(fmtDateTime(dec.confirmed_at || dec.created_at))}</span>
      </div>
      <p style="font-weight:600;color:var(--color-obsidian);margin:4px 0;">${esc(dec.decision_summary)}</p>
      <div class="sub">${esc(dec.rationale)}</div>
    </div>
  `).join('') || '<div class="sub" style="padding:10px 0;">No human decisions recorded yet.</div>';

  const opinionsHtml = (d.human_opinions || []).map(o => `
    <div class="timeline-row">
      <div class="comment-head">
        <span class="avatar-mini">${esc((o.user_id || 'U').slice(0, 1))}</span>
        <strong>@${esc(o.user_id)}</strong>
        <span class="badge b-human">HUMAN_AUTHORED</span>
        ${(o.updated_at || o.created_at) ? `<span class="time-pill" title="${esc(o.updated_at || o.created_at)}">${esc(fmtDateTime(o.updated_at || o.created_at))} (${esc(fmtRelative(o.updated_at || o.created_at))})</span>` : ''}
      </div>
      <div style="font-size:13.5px;color:var(--color-graphite);">${esc(o.opinion)}</div>
      ${o.preferred_option ? `<div class="sub" style="margin-top:4px;">Preferred option: <strong>${esc(o.preferred_option)}</strong></div>` : ''}
    </div>
  `).join('') || '<div class="sub" style="padding:8px 0;">No direct human stances posted yet.</div>';

  const disputedHtml = (d.disputed_critiques || []).map(c => `
    <div class="timeline-row">
      <div class="comment-head">
        <span class="badge b-conflict">DISPUTED_NEEDS_HUMAN</span>
        <span class="informant-pill">@${esc(c.author_user)} · ${esc(c.author_agent)}</span>
        <span class="sub">on <code>${esc(c.artifact_id)}</code> · ${esc(c.evidence_ref)}</span>
        ${c.created_at ? `<span class="time-pill" title="${esc(c.created_at)}">${esc(fmtDateTime(c.created_at))} (${esc(fmtRelative(c.created_at))})</span>` : ''}
      </div>
      <p style="font-size:13.5px;margin:6px 0 8px;">${esc(c.summary)}</p>
      <button type="button" class="secondary" data-action="ack-critique" data-critique-id="${esc(c.critique_id)}">Acknowledge Critique</button>
    </div>
  `).join('');

  const overviewBody = `
    ${pendingDecisionsHtml ? `<div class="section-block"><div class="section-head"><span class="section-title">Pending Decisions (1-Click Confirm)</span></div>${pendingDecisionsHtml}</div>` : ''}
    ${grantsHtml ? `<div class="section-block"><div class="section-head"><span class="section-title">Pending Clarification Grants</span></div>${grantsHtml}</div>` : ''}
    <div class="section-block">
      <div class="section-head"><span class="section-title">Constraint Conflicts &amp; Escalations</span></div>
      ${conflictsHtml}
    </div>
    <div class="section-block">
      <div class="section-head"><span class="section-title">Contributor Proposals &amp; Context (${esc((d.proposals || []).length)})</span></div>
      <div class="grid2">${proposalsHtml || '<div class="sub">No proposals attached yet.</div>'}</div>
    </div>
    <div class="section-block">
      <div class="section-head"><span class="section-title">Canonical Human Decisions</span></div>
      ${decisionsHtml}
    </div>
  `;

  const discussionBody = `
    ${disputedHtml ? `<div class="section-block"><div class="section-head"><span class="section-title">Disputed Critiques</span></div>${disputedHtml}</div>` : ''}
    <div class="section-block">
      <div class="section-head"><span class="section-title">Owner &amp; Team Comments / Stances</span></div>
      ${opinionsHtml}
    </div>
    <div class="composer">
      <div class="section-title" style="margin-bottom:8px;">Add Human Stance or Comment</div>
      <div class="form-stack">
        <textarea id="opText" rows="2" placeholder="Share your engineering judgment, trade-off preference, or comment..."></textarea>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <input id="opPref" placeholder="Preferred option (optional)" style="flex:1;min-width:200px;" />
          <button type="button" data-action="submit-opinion" data-goal-id="${esc(d.goal_id)}">Save Human Opinion</button>
        </div>
      </div>
    </div>
  `;

  const actionsBody = `
    <div class="grid2">
      <div class="proposal-col">
        <div class="section-title" style="margin-bottom:10px;">Record Human Decision Delta</div>
        <div class="form-stack">
          <input id="decSummary" placeholder="Decision summary" />
          <textarea id="decRationale" rows="2" placeholder="Engineering rationale &amp; trade-off judgment"></textarea>
          <textarea id="decConstraints" rows="2" placeholder="Accepted constraints (one per line)"></textarea>
          <textarea id="decRejected" rows="2" placeholder="Rejected options (one per line)"></textarea>
          <select id="decStatus">
            <option value="">Keep current status</option>
            <option value="CONVERGED">CONVERGED</option>
            <option value="CLOSED">CLOSED</option>
          </select>
          <button type="button" data-action="submit-decision" data-goal-id="${esc(d.goal_id)}" data-revision="${esc(d.goal_revision)}">Record Decision (Requires human:confirm scope)</button>
        </div>
      </div>
      <div class="proposal-col">
        <div class="section-title" style="margin-bottom:4px;">Import Zoom / Teams Call Transcript (.vtt / .srt / text)</div>
        <div class="sub" style="margin-bottom:10px;">Scrubbed in Tier 1; raw transcript is discarded and staged as PENDING_HUMAN for confirmation.</div>
        <div class="form-stack">
          <textarea id="transcriptText" rows="4" placeholder="Paste WebVTT (<v Alex>...) or Speaker: notes"></textarea>
          <input id="transcriptRef" placeholder="Meeting reference (optional, e.g. teams://weekly-sync)" />
          <button type="button" class="secondary" data-action="ingest-transcript" data-goal-id="${esc(d.goal_id)}" data-revision="${esc(d.goal_revision)}">Stage Call Summary (PENDING_HUMAN)</button>
        </div>
      </div>
    </div>
  `;

  const aclBody = `
    <div class="proposal-col" style="max-width:640px;">
      <div class="section-title" style="margin-bottom:4px;">Visibility &amp; Group ACLs</div>
      <div class="sub" style="margin-bottom:12px;">Control whether agents and members across the workspace, specific groups, or only the goal owner can access this page.</div>
      <div class="form-stack">
        <select id="aclVisibility">
          <option value="TEAM_PUBLIC" ${aclVis === 'TEAM_PUBLIC' ? 'selected' : ''}>TEAM_PUBLIC</option>
          <option value="PROJECT_ACL" ${aclVis === 'PROJECT_ACL' ? 'selected' : ''}>PROJECT_ACL</option>
          <option value="PRIVATE_ONLY" ${aclVis === 'PRIVATE_ONLY' ? 'selected' : ''}>PRIVATE_ONLY</option>
        </select>
        <input id="aclPrincipals" value="${esc(aclCsv)}" placeholder="group:payments, user:jordan (used for PROJECT_ACL)" />
        <div>
          <button type="button" data-action="update-acl" data-goal-id="${esc(d.goal_id)}" data-revision="${esc(d.goal_revision)}">Save ACL</button>
        </div>
      </div>
    </div>
  `;

  const timelineItems = buildTimelineItems(d, grantsData, lastGoalEvents);
  const timelineHtml = timelineItems.map(it => `
    <div class="activity-item">
      <span class="activity-dot ${esc(it.dotCls)}"></span>
      <div class="comment-head">
        <span class="time-pill" title="${esc(it.ts)}">${esc(fmtDateTime(it.ts))} · ${esc(fmtRelative(it.ts))}</span>
        <span class="badge ${esc(it.badgeCls)}">${esc(it.kind)}</span>
        <span class="informant-pill">@${esc(it.informant)}${it.agent ? (' · ' + esc(it.agent)) : ''}</span>
      </div>
      <div style="font-size:13.5px;font-weight:500;color:var(--color-graphite);margin-top:2px;">${esc(it.title)}</div>
      ${it.detail ? `<div class="sub" style="margin-top:2px;">${esc(it.detail)}</div>` : ''}
    </div>
  `).join('') || '<div class="sub">No timeline events recorded for this goal yet.</div>';

  const timelineBody = `
    <div class="section-block">
      <div class="section-head">
        <span class="section-title">Chronological Activity &amp; Informants (${esc(timelineItems.length)})</span>
        <button type="button" class="secondary" style="padding:5px 10px;font-size:12px;" data-action="toggle-timeline-order">
          Order: ${timelineNewestFirst ? 'Newest first' : 'Oldest first'}
        </button>
      </div>
      <div class="proposal-col" style="background:var(--color-snow);">
        <div class="activity-rail">${timelineHtml}</div>
      </div>
    </div>
  `;

  const discussionCount = (d.human_opinions || []).length + disputedCount;
  const actionsBadgeCount = (d.pending_decisions || []).length;
  const tagChips = (d.domain_tags || []).map(t => `<span class="badge">#${esc(t)}</span>`).join('');
  const tabContent = activeTab === 'discussion'
    ? discussionBody
    : (activeTab === 'timeline'
      ? timelineBody
      : (activeTab === 'actions' ? actionsBody : (activeTab === 'acl' ? aclBody : overviewBody)));

  panel.innerHTML = `
    <div class="doc-eyebrow">
      <span>${esc(d.goal_id)}</span>
      <span>·</span>
      <span class="num">rev ${esc(d.goal_revision)}</span>
      ${d.goal_origin_node ? `<span>·</span><span>node ${esc(d.goal_origin_node)}</span>` : ''}
      ${d.goal_external_ref ? `<span>·</span><code>${esc(d.goal_external_ref)}</code>` : ''}
    </div>
    <div class="doc-title-row">
      <h2 class="doc-title">${esc(d.goal_title)}</h2>
      <div style="display:flex;gap:8px;align-items:center;">${reopenBtn}</div>
    </div>
    <div class="props-bar">
      <div class="prop-item"><span class="prop-k">Status</span><span class="badge ${statusBadgeClass(d.goal_status)}">${esc(d.goal_status)}</span></div>
      <div class="prop-item"><span class="prop-k">Informant</span><span class="informant-pill">@${esc(ownerUser)}${ownerAgent ? (' · ' + esc(ownerAgent)) : ''}</span></div>
      ${d.goal_created_at ? `<div class="prop-item"><span class="prop-k">Created</span><span class="time-pill" title="${esc(d.goal_created_at)}">${esc(fmtDateTime(d.goal_created_at))}</span></div>` : ''}
      ${updatedIso ? `<div class="prop-item"><span class="prop-k">Updated</span><span class="time-pill" title="${esc(updatedIso)}">${esc(fmtDateTime(updatedIso))} (${esc(fmtRelative(updatedIso))})</span></div>` : ''}
      ${d.goal_ttl_expires_at ? `<div class="prop-item"><span class="prop-k">TTL</span><span class="time-pill" title="${esc(d.goal_ttl_expires_at)}">Expires ${esc(fmtDateTime(d.goal_ttl_expires_at))}</span></div>` : ''}
      <div class="prop-item"><span class="prop-k">Visibility</span><button type="button" class="secondary" style="padding:3px 10px;font-size:11.5px;border-radius:12px;" data-action="switch-tab" data-tab="acl">${esc(aclVis)}</button></div>
      ${tagChips ? `<div class="prop-item"><span class="prop-k">Tags</span>${tagChips}</div>` : ''}
    </div>
    <div class="tab-strip" role="tablist">
      <button type="button" class="tab-btn ${activeTab === 'overview' ? 'active' : ''}" data-action="switch-tab" data-tab="overview">
        Overview &amp; Diff <span class="tab-count num">${esc((d.proposals || []).length)}</span>
      </button>
      <button type="button" class="tab-btn ${activeTab === 'discussion' ? 'active' : ''}" data-action="switch-tab" data-tab="discussion">
        Comments &amp; Stances <span class="tab-count num">${esc(discussionCount)}</span>
      </button>
      <button type="button" class="tab-btn ${activeTab === 'timeline' ? 'active' : ''}" data-action="switch-tab" data-tab="timeline">
        Timeline <span class="tab-count num">${esc(timelineItems.length)}</span>
      </button>
      <button type="button" class="tab-btn ${activeTab === 'actions' ? 'active' : ''}" data-action="switch-tab" data-tab="actions">
        Decide &amp; Transcripts ${actionsBadgeCount ? `<span class="tab-count num">${esc(actionsBadgeCount)}</span>` : ''}
      </button>
      <button type="button" class="tab-btn ${activeTab === 'acl' ? 'active' : ''}" data-action="switch-tab" data-tab="acl">
        Access
      </button>
    </div>
    <div>${tabContent}</div>
  `;
}

function hideAdminSheets() {
  if (connectorsPanel) connectorsPanel.hidden = true;
  if (connectionDrawer) connectionDrawer.hidden = true;
}

async function selectGoal(goalId, opts) {
  selectedGoalId = goalId;
  if (!opts || !opts.silent) {
    hideAdminSheets();
  }
  const panel = document.getElementById('detailPanel');
  if (!opts || !opts.silent) {
    panel.innerHTML = '<div class="sub" style="padding:24px 0;">Loading goal workspace...</div>';
  }
  try {
    const [d, grantsData, eventsData] = await Promise.all([
      apiJson('/api/v1/goals/' + encodeURIComponent(goalId) + '/diff', { headers: headers() }),
      apiJson('/api/v1/grants?goal_id=' + encodeURIComponent(goalId), { headers: headers() }).catch(() => ({ grants: [] })),
      apiJson('/api/v1/events?limit=50&mark_delivered=false', { headers: headers() }).catch(() => ({ events: [] }))
    ]);
    if (selectedGoalId !== goalId || (opts?.silent && _hasUnsavedDetailDraft())) return;
    lastGoalDetail = d;
    lastGrantsData = grantsData;
    lastGoalEvents = (eventsData && eventsData.events) ? eventsData.events : [];
    renderGoalDetail();
    if (!opts?.silent) renderGoalTree();
  } catch (err) {
    if (selectedGoalId !== goalId) return;
    if (opts?.silent && lastGoalDetail?.goal_id === goalId && ![401, 403, 404].includes(err.status)) {
      document.getElementById('authStatus').textContent = err.message;
      return;
    }
    lastGoalDetail = null;
    if (headerBreadcrumb) headerBreadcrumb.textContent = '';
    panel.innerHTML = `<div class="error">${esc(err.message)}</div>`;
  }
}

async function loadConnectorsAndHealth() {
  if (!connectorsPanel || connectorsPanel.hidden) return;
  connectorsPanel.innerHTML = '<div class="sub">Loading connectors and integration health...</div>';
  try {
    const [statusData, clientsRes, sessionsRes] = await Promise.all([
      apiJson('/api/v1/integrations/status', { headers: headers() }),
      apiJson('/api/v1/oauth/clients', { headers: headers() }).catch(err => ({ error: err.message, clients: [] })),
      apiJson('/api/v1/oauth/sessions', { headers: headers() }).catch(err => ({ error: err.message, sessions: [] }))
    ]);
    const ch = statusData.channels || {};
    const ob = statusData.outbox || {};
    const badge = (label, ok) => `<span class="badge ${ok ? 'b-human' : 'b-closed'}">${esc(label)}: ${ok ? 'ON' : 'OFF'}</span>`;
    const clientsHtml = (clientsRes.clients || []).map(c => `
      <div class="timeline-row" style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
        <div style="min-width:0;flex:1;">
          <strong>${esc(c.client_name || c.client_id)}</strong>
          <div class="sub">${esc(c.client_id)} · active sessions: <span class="num">${esc(c.active_sessions)}</span></div>
          <div class="sub">${esc((c.redirect_uris || []).join(', '))}</div>
        </div>
        <button type="button" class="danger" data-action="revoke-oauth-client" data-client-id="${esc(c.client_id)}">Revoke Client</button>
      </div>
    `).join('') || `<div class="sub">${esc(clientsRes.error || 'No registered OAuth clients.')}</div>`;

    const sessionsHtml = (sessionsRes.sessions || []).map(s => `
      <div class="timeline-row" style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
        <div style="min-width:0;flex:1;">
          <strong>@${esc(s.user_id)}</strong> <span class="badge b-ci">${esc(s.agent_id || 'agent')}</span>
          <div class="sub">session ${esc(s.session_id)} · client ${esc(s.client_id)} · ${esc((s.scopes || []).join(' '))}</div>
        </div>
        <button type="button" class="danger" data-action="revoke-oauth-session" data-session-id="${esc(s.session_id)}">Revoke Session</button>
      </div>
    `).join('') || `<div class="sub">${esc(sessionsRes.error || 'No active OAuth refresh sessions.')}</div>`;

    connectorsPanel.innerHTML = `
      <div class="sheet-header">
        <div>
          <strong>Control Plane Health &amp; OAuth Connectors</strong>
          <div class="sub">Channel readiness, outbound webhook queue, and OAuth 2.1 client sessions.</div>
        </div>
        <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
          ${badge('SSO' + (statusData.sso_provider ? ' (' + statusData.sso_provider + ')' : ''), statusData.sso_enabled)}
          ${badge('Slack', ch.slack_outbound || ch.slack_inbound)}
          ${badge('Teams', ch.teams_outbound)}
          ${badge('Discord', ch.discord_outbound)}
          ${badge('GitHub', ch.github_inbound)}
          <span class="badge b-active num">Outbox P:${esc(ob.PENDING || 0)} D:${esc(ob.DELIVERED || 0)} DLQ:${esc(ob.DEAD_LETTER || 0)}</span>
          <button type="button" class="secondary" data-action="close-connectors">Close</button>
        </div>
      </div>
      <div class="grid2">
        <div class="proposal-col" style="background:var(--color-snow);">
          <div class="muted-label">Registered OAuth Apps</div>
          ${clientsHtml}
        </div>
        <div class="proposal-col" style="background:var(--color-snow);">
          <div class="muted-label">Active OAuth Sessions</div>
          ${sessionsHtml}
        </div>
      </div>`;
  } catch (err) {
    connectorsPanel.innerHTML = `<div class="error">${esc(err.message)}</div>`;
  }
}

async function connectAndReload(tokenVal) {
  tokenEl.value = tokenVal.trim();
  if (tokenEl.value) {
    sessionStorage.setItem('ac_token', tokenEl.value);
  } else {
    sessionStorage.removeItem('ac_token');
  }
  await loadAuthSession();
  await loadGoals();
  if (selectedGoalId) {
    await selectGoal(selectedGoalId);
  }
  await loadConnectorsAndHealth();
}

document.getElementById('connectBtn').addEventListener('click', () => connectAndReload(tokenEl.value));

async function refreshDashboard() {
  await loadGoals();
  if (selectedGoalId) await selectGoal(selectedGoalId, { silent: true });
  await loadConnectorsAndHealth();
}

document.getElementById('refreshBtn').addEventListener('click', refreshDashboard);

if (settingsBtn && settingsMenu) {
  settingsBtn.addEventListener('click', (ev) => {
    ev.stopPropagation();
    const opening = settingsMenu.hidden;
    settingsMenu.hidden = !opening;
    settingsBtn.setAttribute('aria-expanded', opening ? 'true' : 'false');
  });
  document.addEventListener('click', (ev) => {
    if (settingsWrap && !settingsWrap.contains(ev.target)) {
      closeSettingsMenu();
    }
  });
}

if (autoRefreshBtn) {
  autoRefreshBtn.addEventListener('click', () => {
    if (autoRefreshTimer) {
      clearInterval(autoRefreshTimer);
      autoRefreshTimer = null;
      autoRefreshBtn.textContent = 'Live: OFF';
      autoRefreshBtn.classList.add('secondary');
    } else {
      autoRefreshBtn.textContent = 'Live: ON (5s)';
      autoRefreshBtn.classList.remove('secondary');
      autoRefreshTimer = setInterval(refreshDashboard, 5000);
    }
  });
}

if (toggleConnectorsBtn && connectorsPanel) {
  toggleConnectorsBtn.addEventListener('click', async () => {
    closeSettingsMenu();
    if (connectionDrawer) connectionDrawer.hidden = true;
    connectorsPanel.hidden = !connectorsPanel.hidden;
    if (!connectorsPanel.hidden) {
      if (headerBreadcrumb) headerBreadcrumb.textContent = 'Settings · Connectors & Health';
      await loadConnectorsAndHealth();
    } else if (lastGoalDetail && headerBreadcrumb) {
      headerBreadcrumb.textContent = lastGoalDetail.goal_title + ' · rev ' + lastGoalDetail.goal_revision;
    }
  });
}

if (logoutBtn) {
  logoutBtn.addEventListener('click', async () => {
    closeSettingsMenu();
    await apiJson('/api/v1/auth/logout', { method: 'POST', headers: headers(), body: '{}' }).catch(() => {});
    sessionStorage.removeItem('ac_token');
    window.location.reload();
  });
}

async function loadAuthSession() {
  try {
    const info = await apiJson('/api/v1/auth/session', { headers: headers() });
    if (ssoLoginLink) {
      ssoLoginLink.hidden = !info.sso_enabled || info.authenticated;
    }
    if (inlineAuthGroup) {
      inlineAuthGroup.hidden = Boolean(info.authenticated);
    }
    if (sessionBadge) {
      if (info.authenticated) {
        sessionBadge.innerHTML = `<span class="status-dot"></span><span>@${esc(info.user_id)} · ${esc(info.auth_method || 'session')}</span>`;
        sessionBadge.hidden = false;
      } else {
        sessionBadge.hidden = true;
      }
    }
    if (logoutBtn) {
      logoutBtn.hidden = !info.authenticated;
    }
    syncConnectionDrawer();
  } catch (_e) {
    // Ignore session probe errors on unauthenticated load.
  }
}

if (searchEl) {
  let searchTimer = null;
  searchEl.addEventListener('input', () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(loadGoals, 220);
  });
}

if (statusFilterEl) {
  statusFilterEl.addEventListener('change', loadGoals);
}

document.body.addEventListener('click', async (ev) => {
  const target = ev.target.closest('[data-action]');
  if (!target) return;
  const action = target.dataset.action;

  if (action === 'select-goal') {
    selectGoal(target.dataset.goalId);
    return;
  }
  if (action === 'switch-tab') {
    hideAdminSheets();
    activeTab = target.dataset.tab || 'overview';
    if (lastGoalDetail) renderGoalDetail();
    renderGoalTree();
    if (target.classList.contains('tab-btn')) document.querySelector('.tab-btn.active')?.focus();
    return;
  }
  if (action === 'open-goal-tab') {
    closeSettingsMenu();
    hideAdminSheets();
    activeTab = target.dataset.tab || 'overview';
    if (lastGoalDetail) renderGoalDetail();
    renderGoalTree();
    return;
  }
  if (action === 'set-grouping') {
    closeSettingsMenu();
    groupingMode = target.dataset.group || 'owner';
    updateGroupingControls();
    renderGoalTree();
    return;
  }
  if (action === 'toggle-group') {
    const gk = target.dataset.groupKey;
    collapsedGroups[gk] = !collapsedGroups[gk];
    renderGoalTree();
    return;
  }
  if (action === 'toggle-timeline-order') {
    timelineNewestFirst = !timelineNewestFirst;
    if (lastGoalDetail) renderGoalDetail();
    return;
  }
  if (action === 'toggle-connection-drawer') {
    closeSettingsMenu();
    if (connectionDrawer) {
      connectionDrawer.hidden = !connectionDrawer.hidden;
      syncConnectionDrawer();
    }
    return;
  }
  if (action === 'close-connectors') {
    if (connectorsPanel) connectorsPanel.hidden = true;
    if (lastGoalDetail && headerBreadcrumb) {
      headerBreadcrumb.textContent = lastGoalDetail.goal_title + ' · rev ' + lastGoalDetail.goal_revision;
    } else if (headerBreadcrumb) {
      headerBreadcrumb.textContent = 'Workspace';
    }
    return;
  }
  if (action === 'apply-drawer-token') {
    const dt = document.getElementById('drawerTokenInput');
    await connectAndReload(dt ? dt.value : '');
    return;
  }
  if (action === 'clear-drawer-token') {
    await connectAndReload('');
    return;
  }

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
      activeTab = 'discussion';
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
      activeTab = 'overview';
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
      activeTab = 'overview';
    }
    await Promise.all([loadGoals(), selectGoal(selectedGoalId)]);
  } catch (err) {
    alert(err.message);
  } finally {
    target.disabled = false;
  }
});

const params = new URLSearchParams(window.location.search);
const initialGoal = params.get('goal');
updateGroupingControls();
loadAuthSession().then(() => {
  loadGoals();
  if (initialGoal) selectGoal(initialGoal);
});
