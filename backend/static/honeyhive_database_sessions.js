/* HoneyHive Database sessions. Same-origin GET with a retained evidence page. */
(() => {
  'use strict';
  const el = (tag, text) => {
    const n = document.createElement(tag);
    if (text !== undefined) n.textContent = String(text);
    return n;
  };
  const display = v => v === null || v === undefined ? 'Not recorded' : Array.isArray(v) ? v.join(', ') : String(v);
  const time = v => {
    const d = new Date(v);
    return v && Number.isFinite(d.getTime()) ? new Intl.DateTimeFormat('en-MY', {
      timeZone: 'Asia/Kuala_Lumpur', dateStyle: 'medium', timeStyle: 'medium'
    }).format(d) + ' MYT' : 'Not recorded';
  };
  const activity = {
    'database.auth.accepted': 'Simulated login accepted',
    'database.command.observed': 'Command request observed',
    'database.command.rejected': 'Command request rejected',
  };
  const commandOutcomes = {
    observed_only: 'Observed only', simulated_ok: 'Simulated response',
    session_closed: 'Session ended', unsupported: 'Unsupported command',
  };
  const outcomes = {
    decoy_login_accepted: 'Decoy login accepted', decoy_login_rejected: 'Decoy login rejected',
    decoy_connection_failed: 'Decoy connection failed', simulated_acceptance: 'Simulated login accepted',
  };
  let panel, status, rows, refreshButton, previous, next, request, displayed;
  const button = (text, action) => {
    const b = el('button', text); b.type = 'button'; b.addEventListener('click', action); return b;
  };
  function fields(parent, values) {
    const dl = el('dl'); dl.className = 'hhdb-fields';
    for (const [k, v] of values) dl.append(el('dt', k), el('dd', display(v)));
    parent.append(dl);
  }
  function render(data) {
    const replacement = document.createDocumentFragment();
    for (const s of data.sessions) {
      const details = el('details'); const summary = el('summary');
      const demo = s.evidence_origin === 'local_demo_preview';
      const functional = s.evidence_origin === 'functional_decoy';
      const outcome = Object.hasOwn(outcomes, s.outcome) ? outcomes[s.outcome] : s.outcome.replaceAll('_', ' ');
      summary.textContent = [s.session_id || 'Uncorrelated observation', s.source_ip || 'Source unavailable',
        demo ? 'Local demo preview' : functional ? 'MariaDB audit' : undefined, outcome].filter(Boolean).join(' · ');
      details.append(summary);
      fields(details, [['First observed', time(s.first_seen)], ['Last observed', time(s.last_seen)],
        ['Attempted username', s.username], ['Requested database', s.requested_database],
        ['Duration (ms)', s.duration_ms], ['Close reason', s.close_reason], ['Recorded events', s.event_count],
        ['Lifecycle coverage', s.lifecycle_complete ? 'Complete recorded sequence' :
          functional ? 'Partial audit sequence' : 'Partial or legacy evidence'],
        ['Timeline order', s.order], ['Reference', s.reference]]);
      if (s.timeline_truncated) details.append(el('p', 'Timeline limited to 500 events; outcome uses only displayed evidence.'));
      if (s.metadata_unavailable) details.append(el('p', `${s.metadata_unavailable} event(s) have unavailable or inconsistent metadata.`));
      const timeline = el('ol'); timeline.className = 'hhdb-timeline';
      for (const e of s.timeline) {
        const item = el('li');
        let label = Object.hasOwn(activity, e.event_type) ? activity[e.event_type] : display(e.event_type);
        if (e.evidence_origin === 'functional_decoy') {
          if (e.event_type === 'database.auth.accepted') label = 'Decoy login accepted';
          if (e.event_type === 'database.auth.rejected') label = 'Decoy login rejected';
          if (e.command_outcome === 'table_read') label = 'Table read recorded';
        }
        item.append(el('strong', label), el('p', time(e.timestamp)));
        if (e.command_outcome === 'table_read') {
          item.append(el('p', [e.observed_schema, e.observed_table].filter(Boolean).join('.')));
        } else if (e.event_type === 'database.command.observed') {
          const operation = e.sql_operation || e.command_name;
          const result = Object.hasOwn(commandOutcomes, e.command_outcome) ? commandOutcomes[e.command_outcome] : undefined;
          if (operation || result) item.append(el('p', [operation, result].filter(Boolean).join(' · ')));
        }
        const more = el('details'); more.append(el('summary', 'Captured metadata'));
        fields(more, Object.entries(e).map(([k, v]) => [k.replaceAll('_', ' '), v]));
        item.append(more); timeline.append(item);
      }
      details.append(el('h4', 'Observed timeline'), timeline); replacement.append(details);
    }
    if (!data.sessions.length) replacement.append(el('p', 'No Database observations on this page.'));
    rows.replaceChildren(replacement);
  }
  function publish(state) {
    const busy = state.status === 'pending';
    const failed = state.status === 'error';
    rows.setAttribute('aria-busy', String(busy));
    refreshButton.disabled = busy;
    refreshButton.textContent = failed ? 'Retry Database sessions' : 'Refresh Database sessions';
    if (state.status === 'ready' && state.data !== displayed?.data) {
      render(state.data);
      displayed = state;
    }
    const page = displayed ? Math.floor(displayed.key / 25) + 1 : null;
    const requestedPage = Math.floor((state.key || 0) / 25) + 1;
    previous.disabled = busy || !displayed?.key;
    next.disabled = busy || !displayed?.data.has_more;
    if (state.status === 'ready') {
      HHPanelRequests.announce(status, `${state.data.sessions.length} of ${state.data.total_groups} groups · page ${page} · read ${time(state.receivedAt)}`);
    } else if (failed) {
      HHPanelRequests.announce(status, `Could not load Database sessions for page ${requestedPage}. ${state.error || ''}` +
        (displayed ? ` Last successful data: page ${page}, read ${time(displayed.receivedAt)}, remains visible.` : ''));
    } else if (busy) {
      if (state.error && !state.manual) return;
      HHPanelRequests.announce(status, `Reading Database sessions for page ${requestedPage}…` +
        (displayed && page !== requestedPage ? ` Showing page ${page} while loading.` : ''));
    }
  }
  function mount(target) {
    if (!panel) {
      panel = el('section'); panel.id = 'hhDatabaseSessionsV1'; panel.className = 'hhdb-panel';
      panel.append(el('h3', 'Database sessions'), el('p',
        'Groups follow the recorded session ID and source. MariaDB audit records show decoy logins and reads of synthetic tables. Older handshake observations retain their recorded outcomes.'));
      panel.append(el('p', 'Recorded private or Docker addresses do not identify a public attacker. This view covers Database history independently of the chart range.'));
      status = el('p', 'Loading Database sessions…'); status.setAttribute('role', 'status');
      const actions = el('div'); actions.className = 'hhdb-actions';
      previous = button('Previous', () => request.select(Math.max(0, displayed.key - 25)));
      next = button('Next', () => request.select(displayed.key + 25));
      refreshButton = button('Refresh Database sessions', () =>
        HHPanelRequests.preserveFocus(refreshButton, () => request.refresh({manual: true})));
      actions.append(refreshButton, previous, next);
      rows = el('div'); rows.className = 'hhdb-rows'; panel.append(actions, status, rows);
      request = HHPanelRequests.create({
        retry: true,
        async read({signal, key}) {
          const data = await HHPanelRequests.json(`/api/database-sessions?limit=25&offset=${key || 0}`, {signal});
          if (!Array.isArray(data?.sessions) || !Number.isSafeInteger(data.total_groups) || typeof data.has_more !== 'boolean' ||
              !data.sessions.every(s => typeof s?.outcome === 'string' && Array.isArray(s.timeline) &&
                  s.timeline.every(e => e && typeof e === 'object' && !Array.isArray(e)))) {
            throw new Error('Invalid Database sessions');
          }
          return data;
        },
        onState: publish,
      });
      target.replaceChildren(panel);
      request.select(0);
    } else if (panel.parentNode !== target) target.replaceChildren(panel);
  }
  window.HHDatabaseSessions = Object.freeze({mount});
  document.addEventListener('honeyhive:refresh-database', () => request?.refresh({manual: true}));
  function start() {
    if (panel) return;
    const soc = document.getElementById('socService-database');
    if (soc) mount(soc);
    else {
      const host = el('section'); document.body.append(host); mount(host);
    }
  }
  const ready = () => requestAnimationFrame(() => requestAnimationFrame(start));
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', ready, {once: true}); else ready();
})();
