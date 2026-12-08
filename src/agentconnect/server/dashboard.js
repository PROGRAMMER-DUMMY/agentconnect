const tokenEl = document.getElementById('tokenInput');
const searchEl = document.getElementById('goalSearchInput');
const statusFilterEl = document.getElementById('statusFilter');
const autoRefreshBtn = document.getElementById('autoRefreshBtn');
const toggleConnectorsBtn = document.getElementById('toggleConnectorsBtn');
const connectorsPanel = document.getElementById('connectorsPanel');
const ssoLoginLink = document.getElementById('ssoLoginLink');
const sessionBadge = document.getElementById('sessionBadge');
const logoutBtn = document.getElementById('logoutBtn');
tokenEl.value = sessionStorage.getItem('ac_token') || '';
let selectedGoalId = null;
let autoRefreshTimer = null;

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

async function apiJson(url, opts) {
  const reqOpts = Object.assign({ credentials: 'same-origin' }, opts || {});
  const res = await fetch(url, reqOpts);
  const ctype = res.headers.get('content-type') || '';
  const data = ctype.includes('application/json') ? await res.json() : { error: await res.text() };
  if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
  return data;
}

async function loadGoals() {
  const statusEl = document.getElementById('authStatus');
  statusEl.textContent = '';
  const list = document.getElementById('goalList');
  try {
    const q = searchEl ? searchEl.value.trim() : '';
    const qs = q ? ('?q=' + encodeURIComponent(q)) : '';
    const data = await apiJson('/api/v1/goals' + qs, { headers: headers() });
    const statusWant = statusFilterEl ? statusFilterEl.value : '';
    const filtered = (data.goals || []).filter(g => !statusWant || g.status === statusWant);
    if (!filtered.length) {
      list.innerHTML = '<div class="sub">No matching goals yet.</div>';
      return;
    }
    list.innerHTML = filtered.map(g => `
      <div class="goal-item ${selectedGoalId === g.goal_id ? 'active' : ''}" data-action="select-goal" data-goal-id="${esc(g.goal_id)}">
        <div>
          <span class="badge ${statusBadgeClass(g.status)}">${esc(g.status)}</span>
          <span class="badge">${esc(g.visibility)}</span>
          <span class="sub">rev ${esc(g.revision)}</span>
        </div>
        <div style="font-weight:600;margin:6px 0 4px;">${esc(g.title)}</div>
        <div class="sub">${esc(g.owner_user)} · ${esc(g.owner_agent || 'agent')} · ${esc((g.domain_tags || []).join(', '))}</div>
      </div>
    `).join('');
  } catch (err) {
    if (!tokenEl.value.trim() && String(err.message || '').toLowerCase().includes('bearer')) {
      list.innerHTML = '<div class="sub">Paste your Human Dashboard Token above and click Connect.</div>';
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
  return ['opText', 'opPref', 'decSummary', 'decRationale', 'decConstraints', 'decRejected', 'transcriptText'].some(id => {
    const el = document.getElementById(id);
    return Boolean(el && el.value && el.value.trim());
  });
}

async function selectGoal(goalId, opts) {
  selectedGoalId = goalId;
  const panel = document.getElementById('detailPanel');
  if (!opts || !opts.silent) {
    panel.innerHTML = '<div class="sub">Loading diff...</div>';
  }
  try {
    const [d, grantsData] = await Promise.all([
      apiJson('/api/v1/goals/' + encodeURIComponent(goalId) + '/diff', { headers: headers() }),
      apiJson('/api/v1/grants?goal_id=' + encodeURIComponent(goalId), { headers: headers() }).catch(() => ({ grants: [] }))
    ]);

    const conflictsHtml = d.potential_conflicts.length
      ? d.potential_conflicts.map(c => `<div class="badge b-conflict" style="display:block;margin:4px 0;white-space:normal;">${esc(c)}</div>`).join('')
      : '<div class="sub">No constraint conflicts detected.</div>';

    const proposalsHtml = d.proposals.map(p => {
      const vClass = p.verification_state === 'HUMAN_CONFIRMED' ? 'b-human' : (p.verification_state === 'CI_VERIFIED' ? 'b-ci' : 'b-hyp');
      return `
        <div class="card">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
            <div><strong>${esc(p.author_user)}</strong> <span class="sub">(${esc(p.author_agent)}) · ${esc(p.artifact_id)}</span></div>
            <div>
              <span class="badge ${vClass}">${esc(p.verification_state)}</span>
              ${p.verification_state === 'AGENT_HYPOTHESIS' ? `<button type="button" data-action="confirm-artifact" data-artifact-id="${esc(p.artifact_id)}" data-revision="${esc(p.revision)}">Confirm as Human</button>` : ''}
            </div>
          </div>
          ${p.proposed_option ? `<p><strong>Proposed:</strong> ${esc(p.proposed_option)}</p>` : ''}
          ${p.human_opinion ? `<div class="opinion"><strong>Agent-Relayed Opinion:</strong> ${esc(p.human_opinion)}</div>` : ''}
          <div><strong>Constraints:</strong><ul>${(p.constraints || []).map(x => `<li>${esc(x)}</li>`).join('') || '<li>None</li>'}</ul></div>
          ${(p.assumptions || []).length ? `<div><strong>Assumptions:</strong><ul>${p.assumptions.map(x => `<li>${esc(x)}</li>`).join('')}</ul></div>` : ''}
          ${(p.evidence_refs || []).length ? `<div class="sub"><strong>Evidence:</strong> ${p.evidence_refs.map(x => `<code>${esc(x)}</code>`).join(' ')}</div>` : ''}
          ${(p.open_questions || []).length ? `<div><strong>Open Questions:</strong><ul>${p.open_questions.map(x => `<li>${esc(x)}</li>`).join('')}</ul></div>` : ''}
        </div>`;
    }).join('');

    const opinionsHtml = (d.human_opinions || []).map(o => `
      <div class="opinion">
        <strong>${esc(o.user_id)}</strong> <span class="badge b-human">HUMAN_AUTHORED</span>: ${esc(o.opinion)}
        ${o.preferred_option ? `<div class="sub">Preferred: ${esc(o.preferred_option)}</div>` : ''}
      </div>
    `).join('') || '<div class="sub">No human-authored stances set directly yet.</div>';

    const disputedHtml = (d.disputed_critiques || []).map(c => `
      <div class="card">
        <span class="badge b-conflict">DISPUTED_NEEDS_HUMAN</span>
        <strong>${esc(c.author_user)}</strong> <span class="sub">(${esc(c.author_agent)})</span> on <code>${esc(c.artifact_id)}</code> (${esc(c.evidence_ref)})
        <p>${esc(c.summary)}</p>
        <button type="button" class="secondary" data-action="ack-critique" data-critique-id="${esc(c.critique_id)}">Acknowledge</button>
      </div>
    `).join('');

    const disputedCount = (d.disputed_critiques || []).length;
    const pendingDecisionsHtml = (d.pending_decisions || []).map(dec => `
      <div class="card">
        <span class="badge b-stale">PENDING_HUMAN DRAFT</span>
        <span class="sub">proposed by ${esc(dec.decided_by)} (${esc(dec.proposed_by_agent || 'agent')})</span>
        <p><strong>${esc(dec.decision_summary)}</strong></p>
        <div class="sub">Rationale: ${esc(dec.rationale)}</div>
        ${(dec.accepted_constraints || []).length ? `<div style="margin-top:6px;"><strong>Accepted Constraints:</strong><ul>${dec.accepted_constraints.map(x => `<li>${esc(x)}</li>`).join('')}</ul></div>` : ''}
        ${(dec.rejected_options || []).length ? `<div><strong>Rejected Options:</strong><ul>${dec.rejected_options.map(x => `<li>${esc(x)}</li>`).join('')}</ul></div>` : ''}
        ${Object.keys(dec.resolved_questions || {}).length ? `<div><strong>Resolved Questions:</strong><ul>${Object.entries(dec.resolved_questions).map(([k, v]) => `<li>${esc(k)}: ${esc(v)}</li>`).join('')}</ul></div>` : ''}
        ${disputedCount ? `<div class="badge b-conflict" style="margin-top:6px;">Warning: ${esc(disputedCount)} disputed critique(s) will be acknowledged on Confirm</div>` : ''}
        <div style="margin-top:8px;display:flex;gap:8px;">
          <button type="button" data-action="confirm-decision" data-decision-id="${esc(dec.decision_id)}" data-approve="true">Confirm Decision</button>
          <button type="button" class="danger" data-action="confirm-decision" data-decision-id="${esc(dec.decision_id)}" data-approve="false">Reject</button>
        </div>
      </div>
    `).join('');

    const decisionsHtml = d.latest_decisions.map(dec => `
      <div class="card">
        <span class="badge b-human">HUMAN_CONFIRMED DECISION</span>
        <span class="sub">by ${esc(dec.decided_by)} at rev ${esc(dec.goal_revision)}</span>
        <p><strong>${esc(dec.decision_summary)}</strong></p>
        <div class="sub">Rationale: ${esc(dec.rationale)}</div>
      </div>
    `).join('') || '<div class="sub">No human decisions recorded yet.</div>';

    const pendingGrants = (grantsData.grants || []).filter(g => g.status === 'PENDING_CONSENT');
    const grantsHtml = pendingGrants.map(g => `
      <div class="card">
        <div><strong>${esc(g.requester_user)}</strong> asks <strong>${esc(g.granter_user)}</strong> (${esc(g.grant_id)})</div>
        <p>${esc(g.question)}</p>
        <div class="sub">Reason: ${esc(g.reason)}</div>
        <div style="display:flex;gap:8px;margin-top:8px;">
          <input id="grantExtract_${esc(g.grant_id)}" placeholder="Sanitized clarification snippet" style="flex:1;" />
          <button type="button" data-action="resolve-grant" data-grant-id="${esc(g.grant_id)}" data-approve="true">Approve</button>
          <button type="button" class="danger" data-action="resolve-grant" data-grant-id="${esc(g.grant_id)}" data-approve="false">Deny</button>
        </div>
      </div>
    `).join('');

    const reopenBtn = (d.goal_status === 'CLOSED' || d.goal_status === 'CONVERGED')
      ? `<button type="button" class="secondary" data-action="reopen-goal" data-goal-id="${esc(d.goal_id)}" data-revision="${esc(d.goal_revision)}">Reopen Goal</button>`
      : '';
    const aclCsv = (d.goal_acl_principals || []).join(', ');
    const aclVis = d.goal_visibility || 'TEAM_PUBLIC';

    panel.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;">
        <h2 style="margin-top:0;">${esc(d.goal_title)} <span class="sub">(${esc(d.goal_id)} · ${esc(d.goal_status)} · ${esc(aclVis)} · rev ${esc(d.goal_revision)})</span></h2>
        ${reopenBtn}
      </div>
      <div class="card"><strong>Conflicts &amp; Escalations</strong><div style="margin-top:6px;">${conflictsHtml}</div></div>
      ${disputedHtml}
      <div class="card"><strong>Direct Human Opinions</strong><div style="margin-top:6px;">${opinionsHtml}</div></div>
      <div class="grid2">${proposalsHtml}</div>
      ${pendingDecisionsHtml ? `<div class="card"><strong>Pending Decisions (1-Click Confirm)</strong>${pendingDecisionsHtml}</div>` : ''}
      ${grantsHtml ? `<div class="card"><strong>Pending Clarification Grants</strong>${grantsHtml}</div>` : ''}
      <div class="card">
        <strong>Human Decisions (Synced to All Local Agents)</strong>
        <div style="margin-top:8px;">${decisionsHtml}</div>
      </div>
      <div class="card">
        <strong>Visibility &amp; Group ACLs</strong>
        <div style="display:flex;flex-wrap:wrap;gap:8px;margin-top:8px;align-items:center;">
          <select id="aclVisibility">
            <option value="TEAM_PUBLIC" ${aclVis === 'TEAM_PUBLIC' ? 'selected' : ''}>TEAM_PUBLIC</option>
            <option value="PROJECT_ACL" ${aclVis === 'PROJECT_ACL' ? 'selected' : ''}>PROJECT_ACL</option>
            <option value="PRIVATE_ONLY" ${aclVis === 'PRIVATE_ONLY' ? 'selected' : ''}>PRIVATE_ONLY</option>
          </select>
          <input id="aclPrincipals" value="${esc(aclCsv)}" placeholder="group:payments, user:jordan (used for PROJECT_ACL)" style="flex:1;min-width:220px;" />
          <button type="button" class="secondary" data-action="update-acl" data-goal-id="${esc(d.goal_id)}" data-revision="${esc(d.goal_revision)}">Save ACL</button>
        </div>
      </div>
      <div class="card">
        <strong>Set Your Human Opinion</strong>
        <div style="display:grid;gap:8px;margin-top:8px;">
          <input id="opText" placeholder="Your personal engineering opinion / trade-off preference" />
          <input id="opPref" placeholder="Preferred option (optional)" />
          <button type="button" class="secondary" data-action="submit-opinion" data-goal-id="${esc(d.goal_id)}">Save Human Opinion</button>
        </div>
      </div>
      <div class="card">
        <strong>Record Human Decision Delta</strong>
        <div style="display:grid;gap:8px;margin-top:8px;">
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
      <div class="card">
        <strong>Import Zoom / Teams Call Transcript (.vtt / .srt / text)</strong>
        <div class="sub">Scrubbed in Tier 1; raw transcript is discarded and staged as PENDING_HUMAN for confirmation.</div>
        <div style="display:grid;gap:8px;margin-top:8px;">
          <textarea id="transcriptText" rows="3" placeholder="Paste WebVTT (<v Alex>...) or Speaker: notes"></textarea>
          <input id="transcriptRef" placeholder="Meeting reference (optional, e.g. teams://weekly-sync)" />
          <button type="button" class="secondary" data-action="ingest-transcript" data-goal-id="${esc(d.goal_id)}" data-revision="${esc(d.goal_revision)}">Stage Call Summary (PENDING_HUMAN)</button>
        </div>
      </div>
    `;
    await loadGoals();
  } catch (err) {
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
      <div class="card" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
        <div>
          <strong>${esc(c.client_name || c.client_id)}</strong>
          <div class="sub">${esc(c.client_id)} · active sessions: ${esc(c.active_sessions)}</div>
          <div class="sub">${esc((c.redirect_uris || []).join(', '))}</div>
        </div>
        <button type="button" class="danger" data-action="revoke-oauth-client" data-client-id="${esc(c.client_id)}">Revoke Client</button>
      </div>
    `).join('') || `<div class="sub">${esc(clientsRes.error || 'No registered OAuth clients.')}</div>`;

    const sessionsHtml = (sessionsRes.sessions || []).map(s => `
      <div class="card" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
        <div>
          <strong>${esc(s.user_id)}</strong> <span class="badge b-ci">${esc(s.agent_id || 'agent')}</span>
          <div class="sub">session ${esc(s.session_id)} · client ${esc(s.client_id)} · ${esc((s.scopes || []).join(' '))}</div>
        </div>
        <button type="button" class="danger" data-action="revoke-oauth-session" data-session-id="${esc(s.session_id)}">Revoke Session</button>
      </div>
    `).join('') || `<div class="sub">${esc(sessionsRes.error || 'No active OAuth refresh sessions.')}</div>`;

    connectorsPanel.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:10px;flex-wrap:wrap;">
        <strong>Control Plane Health &amp; OAuth Connectors</strong>
        <div>
          ${badge('SSO' + (statusData.sso_provider ? ' (' + statusData.sso_provider + ')' : ''), statusData.sso_enabled)}
          ${badge('Slack', ch.slack_outbound || ch.slack_inbound)}
          ${badge('Teams', ch.teams_outbound || ch.teams_inbound)}
          ${badge('Zoom', ch.zoom_inbound)}
          ${badge('Discord', ch.discord_outbound)}
          ${badge('GitHub', ch.github_inbound)}
          <span class="badge b-active">Outbox P:${esc(ob.PENDING || 0)} D:${esc(ob.DELIVERED || 0)} DLQ:${esc(ob.DEAD_LETTER || 0)}</span>
        </div>
      </div>
      <div class="grid2">
        <div><strong>Registered OAuth Apps</strong><div style="margin-top:6px;">${clientsHtml}</div></div>
        <div><strong>Active OAuth Sessions</strong><div style="margin-top:6px;">${sessionsHtml}</div></div>
      </div>`;
  } catch (err) {
    connectorsPanel.innerHTML = `<div class="error">${esc(err.message)}</div>`;
  }
}

document.getElementById('connectBtn').addEventListener('click', async () => {
  sessionStorage.setItem('ac_token', tokenEl.value.trim());
  await loadGoals();
  if (selectedGoalId) {
    await selectGoal(selectedGoalId);
  }
  await loadConnectorsAndHealth();
});
document.getElementById('refreshBtn').addEventListener('click', async () => {
  await loadGoals();
  if (selectedGoalId) {
    await selectGoal(selectedGoalId);
  }
  await loadConnectorsAndHealth();
});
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
      autoRefreshTimer = setInterval(async () => {
        await loadGoals();
        if (selectedGoalId && !_hasUnsavedDetailDraft()) {
          await selectGoal(selectedGoalId, { silent: true });
        }
        await loadConnectorsAndHealth();
      }, 5000);
    }
  });
}
if (toggleConnectorsBtn && connectorsPanel) {
  toggleConnectorsBtn.addEventListener('click', async () => {
    connectorsPanel.hidden = !connectorsPanel.hidden;
    if (!connectorsPanel.hidden) {
      await loadConnectorsAndHealth();
    }
  });
}
if (logoutBtn) {
  logoutBtn.addEventListener('click', async () => {
    await apiJson('/api/v1/auth/logout', { method: 'POST', headers: headers(), body: '{}' }).catch(() => {});
    sessionStorage.removeItem('ac_token');
    tokenEl.value = '';
    await loadAuthSession();
    await loadGoals();
  });
}
async function loadAuthSession() {
  try {
    const info = await apiJson('/api/v1/auth/session', { headers: headers() });
    if (ssoLoginLink) {
      ssoLoginLink.hidden = !info.sso_enabled || info.authenticated;
    }
    if (sessionBadge) {
      if (info.authenticated) {
        sessionBadge.textContent = info.user_id + ' (' + (info.auth_method || 'session') + ')';
        sessionBadge.hidden = false;
      } else {
        sessionBadge.hidden = true;
      }
    }
    if (logoutBtn) {
      logoutBtn.hidden = !(info.authenticated && !tokenEl.value.trim());
    }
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
  target.disabled = true;
  try {
    if (action === 'confirm-artifact') {
      await apiJson('/api/v1/artifacts/' + encodeURIComponent(target.dataset.artifactId) + '/confirm', {
        method: 'POST', headers: headers(),
        body: JSON.stringify({ target_state: 'HUMAN_CONFIRMED', expected_revision: Number(target.dataset.revision) })
      });
      await selectGoal(selectedGoalId);
    } else if (action === 'ack-critique') {
      await apiJson('/api/v1/critiques/' + encodeURIComponent(target.dataset.critiqueId) + '/acknowledge', {
        method: 'POST', headers: headers(), body: '{}'
      });
      await selectGoal(selectedGoalId);
    } else if (action === 'confirm-decision') {
      await apiJson('/api/v1/decisions/' + encodeURIComponent(target.dataset.decisionId) + '/confirm', {
        method: 'POST', headers: headers(),
        body: JSON.stringify({ approve: target.dataset.approve === 'true', new_goal_status: target.dataset.approve === 'true' ? 'CONVERGED' : null })
      });
      await selectGoal(selectedGoalId);
    } else if (action === 'resolve-grant') {
      const gid = target.dataset.grantId;
      const extractEl = document.getElementById('grantExtract_' + gid);
      await apiJson('/api/v1/grants/' + encodeURIComponent(gid) + '/resolve', {
        method: 'POST', headers: headers(),
        body: JSON.stringify({ approve: target.dataset.approve === 'true', response_extract: extractEl ? extractEl.value.trim() : null })
      });
      await selectGoal(selectedGoalId);
    } else if (action === 'reopen-goal') {
      await apiJson('/api/v1/goals/' + encodeURIComponent(target.dataset.goalId) + '/reopen', {
        method: 'POST', headers: headers(),
        body: JSON.stringify({ reason: 'Reopened via Control Dashboard', expected_revision: Number(target.dataset.revision) })
      });
      await selectGoal(selectedGoalId);
    } else if (action === 'update-acl') {
      const vis = document.getElementById('aclVisibility').value;
      const acls = document.getElementById('aclPrincipals').value.split(',').map(s => s.trim()).filter(Boolean);
      await apiJson('/api/v1/goals/' + encodeURIComponent(target.dataset.goalId) + '/acl', {
        method: 'POST', headers: headers(),
        body: JSON.stringify({ visibility: vis, acl_principals: acls, expected_revision: Number(target.dataset.revision) })
      });
      await selectGoal(selectedGoalId);
    } else if (action === 'revoke-oauth-client') {
      await apiJson('/api/v1/oauth/clients/' + encodeURIComponent(target.dataset.clientId), {
        method: 'DELETE', headers: headers()
      });
      await loadConnectorsAndHealth();
    } else if (action === 'revoke-oauth-session') {
      await apiJson('/api/v1/oauth/sessions/' + encodeURIComponent(target.dataset.sessionId), {
        method: 'DELETE', headers: headers()
      });
      await loadConnectorsAndHealth();
    } else if (action === 'submit-opinion') {
      const op = document.getElementById('opText').value.trim();
      const pref = document.getElementById('opPref').value.trim() || null;
      if (!op) throw new Error('Opinion text is required');
      await apiJson('/api/v1/goals/' + encodeURIComponent(target.dataset.goalId) + '/opinions', {
        method: 'POST', headers: headers(),
        body: JSON.stringify({ opinion: op, preferred_option: pref })
      });
      await selectGoal(selectedGoalId);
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
      await selectGoal(selectedGoalId);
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
      await selectGoal(selectedGoalId);
    }
  } catch (err) {
    alert(err.message);
  } finally {
    target.disabled = false;
  }
});

const params = new URLSearchParams(window.location.search);
const initialGoal = params.get('goal');
loadAuthSession().then(() => {
  if (initialGoal) {
    selectGoal(initialGoal);
  } else {
    loadGoals();
  }
});
