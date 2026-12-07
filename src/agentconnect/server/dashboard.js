const tokenEl = document.getElementById('tokenInput');
const searchEl = document.getElementById('goalSearchInput');
const statusFilterEl = document.getElementById('statusFilter');
tokenEl.value = sessionStorage.getItem('ac_token') || '';
let selectedGoalId = null;

function headers() {
  const h = { 'Content-Type': 'application/json' };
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
  const res = await fetch(url, opts);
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
    const qs = q ? ('?query=' + encodeURIComponent(q)) : '';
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

async function selectGoal(goalId) {
  selectedGoalId = goalId;
  const panel = document.getElementById('detailPanel');
  panel.innerHTML = '<div class="sub">Loading diff...</div>';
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

    const pendingDecisionsHtml = (d.pending_decisions || []).map(dec => `
      <div class="card">
        <span class="badge b-stale">PENDING_HUMAN DRAFT</span>
        <span class="sub">proposed by ${esc(dec.decided_by)} (${esc(dec.proposed_by_agent || 'agent')})</span>
        <p><strong>${esc(dec.decision_summary)}</strong></p>
        <div class="sub">Rationale: ${esc(dec.rationale)}</div>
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

    panel.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;">
        <h2 style="margin-top:0;">${esc(d.goal_title)} <span class="sub">(${esc(d.goal_id)} · ${esc(d.goal_status)} · rev ${esc(d.goal_revision)})</span></h2>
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
    `;
    await loadGoals();
  } catch (err) {
    panel.innerHTML = `<div class="error">${esc(err.message)}</div>`;
  }
}

document.getElementById('connectBtn').addEventListener('click', async () => {
  sessionStorage.setItem('ac_token', tokenEl.value.trim());
  await loadGoals();
  if (selectedGoalId) {
    await selectGoal(selectedGoalId);
  }
});
document.getElementById('refreshBtn').addEventListener('click', loadGoals);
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
    }
  } catch (err) {
    alert(err.message);
  } finally {
    target.disabled = false;
  }
});

const params = new URLSearchParams(window.location.search);
const initialGoal = params.get('goal');
if (initialGoal) {
  selectGoal(initialGoal);
} else {
  loadGoals();
}
