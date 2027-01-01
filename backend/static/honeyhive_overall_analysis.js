/* Render verified overall analysis without treating captured values as markup. */
(() => {
  'use strict';
  const names = {ssh: 'SSH', web: 'Web Login', database: 'Database', 'cross-service': 'Cross-service'};
  const order = ['Preventive hardening', 'Investigation actions', 'Incident response'];
  const eventLabels = {
    'cowrie.login.success': 'Simulated SSH login accepted', 'cowrie.login.failed': 'SSH login failed',
    'cowrie.command.input': 'SSH command input captured', 'web.login.failed': 'Web login failed',
    'web.login.accepted': 'Web decoy login accepted', 'web.session.page': 'Web page visited',
    'web.session.action': 'Web action recorded', 'web.session.closed': 'Web session closed',
    'database.connection': 'Database connection opened', 'database.handshake.parsed': 'Database handshake parsed',
    'database.auth.accepted': 'Database decoy login accepted', 'database.auth.rejected': 'Database login rejected',
    'database.command.observed': 'Database activity recorded', 'database.connection.closed': 'Database connection closed'
  };
  const el = (tag, value, cls) => {
    const node = document.createElement(tag);
    if (value !== undefined) node.textContent = String(value);
    if (cls) node.className = cls;
    return node;
  };
  const formatDate = value => {
    if (!value) return 'Unavailable';
    const instant = new Date(value);
    return Number.isNaN(instant.getTime()) ? String(value) : instant.toISOString().slice(0, 19).replace('T', ' ') + ' UTC';
  };
  const formatHeaderDate = value => {
    if (!value) return 'Unavailable';
    const instant = new Date(value);
    return Number.isNaN(instant.getTime()) ? String(value) : instant.toLocaleString('en-GB', {
      timeZone: 'UTC', day: 'numeric', month: 'short', year: 'numeric',
      hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23'
    }) + ' UTC';
  };
  const findingId = id => 'hhOverallFinding-' + id;
  const count = value => Number.isSafeInteger(value) && value >= 0 ? value : 0;

  function link(label, id) {
    const node = el('a', label);
    node.href = '#' + findingId(id);
    node.addEventListener('click', event => {
      const target = document.getElementById(findingId(id));
      if (!target) return;
      event.preventDefault();
      target.open = true;
      const owner = target.closest('.hh-overall-supporting');
      if (owner) owner.open = true;
      target.querySelector('summary').focus({preventScroll: true});
      target.scrollIntoView({block: 'start'});
    });
    return node;
  }

  function section(title, cls) {
    const node = el('section', undefined, cls || 'hh-overall-section');
    node.append(el('h3', title));
    return node;
  }

  function disclosure(label, cls) {
    const node = el('details', undefined, cls || 'hh-overall-disclosure');
    node.append(el('summary', label));
    return node;
  }

  function metric(label, value, note) {
    const box = el('div', undefined, 'hh-overall-metric');
    box.append(el('span', label), el('strong', value ?? '—'));
    if (note) box.append(el('small', note));
    return box;
  }

  function reportScope(report) {
    const summary = report.summary;
    const scope = report.scope || {};
    const total = count(scope.total_stored_events ?? summary.total_events);
    const excluded = count(scope.demo_events_excluded ?? summary.demo_event_count);
    return {
      total,
      excluded,
      included: count(scope.records_in_scope ?? Math.max(0, total - excluded)),
      latest: scope.latest_recorded_at || report.provenance?.evidence_at || summary.last_seen
    };
  }

  function provenanceStatus(provenance) {
    const mode = provenance.original_mode || provenance.mode;
    if (mode === 'live_ollama') {
      return provenance.mode === 'cached' ? 'AI analysis · Cached Ollama result' : 'AI analysis · Live Ollama';
    }
    if (mode === 'local_fallback') {
      return provenance.mode === 'cached' ? 'Evidence summary · Cached fallback · AI unavailable' : 'Evidence summary · AI unavailable';
    }
    if (mode === 'deterministic' || provenance.model_attempted === false) {
      return 'Evidence summary · AI analysis not run for this snapshot';
    }
    if (mode === 'historical') return 'Historical report';
    return 'Evidence summary · AI status unavailable';
  }

  function statusPanel(report) {
    const panel = el('section', undefined, 'hh-overall-section hh-overall-header');
    panel.setAttribute('aria-label', 'Report status and scope');
    const provenance = report.provenance || {};
    const scope = reportScope(report);
    panel.append(el('strong', provenanceStatus(provenance), 'hh-overall-status'),
      el('p', `${scope.included} non-demo records in scope · ${scope.excluded} demo events excluded`, 'hh-overall-scope'),
      el('p', 'Latest recorded activity ' + formatHeaderDate(scope.latest)),
      el('p', 'Refreshed ' + formatHeaderDate(report.coverage?.read_at || report.read_at || provenance.evidence_read_at), 'hh-overall-muted'));
    if (provenance.mode === 'cached' && (provenance.original_mode || provenance.mode) === 'deterministic') {
      panel.append(el('p', 'Cached evidence summary', 'hh-overall-muted'));
    }
    if ((provenance.original_mode || provenance.mode) === 'local_fallback') {
      panel.append(el('p', report.analysis.message, 'hh-overall-muted'));
    }
    const coverage = report.coverage;
    if (coverage?.status === 'stale') {
      panel.append(el('p', 'The previous result is shown. ' + count(coverage.unassessed_events) +
        ' new or changed records await analysis.', 'hh-overall-status'));
    }
    return panel;
  }

  function summaryPanel(report) {
    const panel = disclosure('Service breakdown', 'hh-overall-section hh-overall-disclosure');
    const summary = report.summary;
    const {ssh, web, database} = summary.services;
    const scope = reportScope(report);
    const metrics = el('div', undefined, 'hh-overall-metrics');
    metrics.append(metric('Stored events', scope.total, `${scope.included} in scope · ${scope.excluded} demo events excluded`),
      metric('SSH', ssh.events, `${ssh.connections} connections · ${ssh.sessions} session groups · ${ssh.simulated_logins} simulated accepts · ${ssh.failed_logins} failures · ${ssh.commands} inputs`),
      metric('Web Login', web.events, `${web.failed_logins} failed logins · ${count(web.successful_decoy_logins)} successful decoy logins · ${web.usernames} usernames · ${web.source_ips} recorded addresses`),
      metric('Database', database.events, `${database.connections} connections · ${count(database.handshake_responses)} handshake responses · ${database.parsed_handshakes} parsed handshakes · ${count(database.simulated_rejections)} simulated rejections · ${count(database.rejected_decoy_logins)} failed decoy logins · ${count(database.successful_decoy_logins)} successful decoy logins · ${count(database.table_reads)} table reads`));
    panel.append(metrics);
    for (const [service, values] of Object.entries(summary.services)) {
      if (values.demo_events) panel.append(el('p', `${names[service] || service} totals include ${values.demo_events} excluded demo events.`, 'hh-overall-muted'));
    }
    if (summary.first_seen) panel.append(el('p', 'Stored history ' + formatDate(summary.first_seen) + ' to ' + formatDate(summary.last_seen), 'hh-overall-muted'));
    return panel;
  }

  function analysisPanel(report, titles) {
    const panel = section('AI analysis');
    for (const item of report.analysis.interpretations) {
      panel.append(el('p', item.text));
      if (item.action_context) panel.append(el('p', item.action_context, 'hh-overall-muted'));
      panel.append(link('Supporting evidence for ' + (titles.get(item.finding_id) || item.title || 'this interpretation'), item.finding_id));
    }
    return panel;
  }

  function recommendationsPanel(recommendations, titles) {
    const panel = disclosure('Security recommendations', 'hh-overall-section hh-overall-disclosure');
    if (!recommendations.length) panel.append(el('p', 'No specific actions are supported by the current evidence.'));
    const kinds = [...new Set([...order, ...recommendations.map(item => item.kind)])];
    for (const kind of kinds) {
      const group = recommendations.filter(item => item.kind === kind);
      if (!group.length) continue;
      panel.append(el('h4', kind));
      for (const item of group) {
        const detail = disclosure(item.title);
        detail.append(el('p', item.reason));
        if (item.why) detail.append(el('p', item.why, 'hh-overall-muted'));
        const sources = el('ul');
        for (const id of item.finding_ids) {
          const li = el('li');
          li.append(link('Evidence for ' + (titles.get(id) || id), id));
          sources.append(li);
        }
        detail.append(sources);
        panel.append(detail);
      }
    }
    return panel;
  }

  function priority(value) {
    return {high: 'High review priority', medium: 'Elevated review priority', low: 'Routine review'}[value] || 'Review';
  }

  function findingsPanel(report) {
    const panel = section('Findings to check');
    const findings = report.findings.filter(item => item.requires_review ?? ['high', 'medium'].includes(item.priority));
    if (!findings.length) {
      const commandCount = report.summary.services.ssh.commands;
      const signals = report.findings.find(item => item.id === 'ssh-command-review')?.signals;
      const commandsReviewed = Number.isSafeInteger(commandCount) && commandCount >= 0 &&
        (commandCount === 0 || signals && signals.routine_inputs === commandCount &&
          signals.flagged_inputs === 0 && signals.unclassified_inputs === 0 && signals.unavailable_inputs === 0);
      const coverageComplete = report.detail.metadata_unavailable_events === 0 &&
        report.detail.timestamps_unavailable_events === 0;
      let message = 'No specific checks were identified from the available evidence.';
      if (!reportScope(report).included) {
        message = 'No non-demo records are in scope.';
      } else if (report.detail.status === 'unavailable') {
        message = 'The available records have no highlighted findings. Some evidence could not be reviewed.';
      } else if (report.detail.status === 'ready') {
        message = 'This evidence summary has no highlighted findings.';
      } else if (report.detail.status === 'completed' && commandsReviewed && coverageComplete) {
        message = 'The reviewed activity looks routine. No specific checks are indicated by this evidence.';
      }
      panel.append(el('p', message));
    }
    for (const finding of findings) {
      const card = el('article', undefined, 'hh-overall-finding');
      card.append(el('h4', [names[finding.service], finding.title].filter(Boolean).join(' · ')),
        el('p', finding.story || finding.description));
      if (['high', 'medium'].includes(finding.priority)) card.append(el('p', priority(finding.priority), 'hh-overall-muted'));
      const next = el('p', undefined, 'hh-overall-next-step');
      next.append(el('strong', 'Next step '), document.createTextNode(finding.next_step || finding.action));
      card.append(next);
      if (finding.evidence_limit) card.append(el('p', finding.evidence_limit, 'hh-overall-limit'));
      card.append(link(finding.evidence_label || 'Open supporting evidence', finding.id));
      panel.append(card);
    }
    return panel;
  }

  function evidenceCard(event) {
    const card = el('li', undefined, 'hh-overall-evidence');
    card.append(el('strong', eventLabels[event.event_type] || event.event_type),
      el('time', formatDate(event.timestamp)), el('code', event.id));
    if (event.source_ip) card.append(el('small', 'Recorded source · ' + event.source_ip));
    if (event.command) card.append(el('code', event.command));
    if (event.command_category) card.append(el('small', event.command_category));
    if (event.username) card.append(el('small', 'Attempted username · ' + event.username));
    if (event.requested_database) card.append(el('small', 'Requested database · ' + event.requested_database));
    if (event.route) card.append(el('code', event.route));
    if (event.action) card.append(el('small', 'Action · ' + event.action));
    if (event.record_id) card.append(el('code', event.record_id));
    if (event.observed_table) card.append(el('code', [event.observed_schema, event.observed_table].filter(Boolean).join('.')));
    return card;
  }

  function evidencePanel(report) {
    const panel = disclosure('Supporting evidence and full references', 'hh-overall-section hh-overall-disclosure hh-overall-supporting');
    for (const finding of report.findings) {
      const detail = disclosure([names[finding.service], finding.title].filter(Boolean).join(' · '));
      detail.id = findingId(finding.id);
      detail.append(el('p', finding.story || finding.description), el('p', finding.interpretation, 'hh-overall-muted'));
      if (finding.evidence_limit) detail.append(el('p', finding.evidence_limit, 'hh-overall-limit'));
      const scope = finding.evidence_scope;
      if (scope) {
        detail.append(el('p', `${scope.kind === 'session' ? 'Session' : 'Event'} reference ${scope.reference}`, 'hh-overall-muted'));
        if (scope.source_ip) detail.append(el('p', 'Recorded source ' + scope.source_ip, 'hh-overall-muted'));
      }
      if (finding.evidence_is_sample) {
        const loaded = count(finding.evidence_loaded_events);
        const total = finding.evidence_total_events;
        const coverage = Number.isSafeInteger(total) && total >= loaded
          ? `Showing ${loaded} of ${total} session records. Full session records are available in Service evidence.`
          : `Showing ${loaded} records with verified session provenance. Session coverage is incomplete.`;
        detail.append(el('p', coverage, 'hh-overall-muted'));
      }
      const evidence = el('ol', undefined, 'hh-overall-evidence-list');
      for (const event of finding.evidence) evidence.append(evidenceCard(event));
      detail.append(evidence);
      if (scope && ['ssh', 'database'].includes(scope.service) && window.HHSessionChat) {
        const button = window.HHSessionChat.button(scope);
        button.type = 'button';
        button.textContent = 'Ask HoneyHive about this session';
        detail.append(button);
      }
      panel.append(detail);
    }
    return panel;
  }

  function init() {
    const root = document.getElementById('hhOverallBody');
    if (!root) return;
    const run = root.querySelector('#fastInvestigateBtn');
    const refresh = root.querySelector('#hhOverallRefresh');
    const results = root.querySelector('#hhOverallReport');
    const status = root.querySelector('#hhOverallStatus');
    let current;
    let readAt;

    function render(report) {
      const titles = new Map(report.findings.map(item => [item.id, item.title]));
      const panels = [statusPanel(report), findingsPanel(report)];
      if (report.analysis.interpretations.length) panels.push(analysisPanel(report, titles));
      panels.push(summaryPanel(report), evidencePanel(report), recommendationsPanel(report.recommendations, titles));
      results.replaceChildren(...panels);
      current = report;
    }

    async function load(detailed, initiatingButton) {
      if (results.getAttribute('aria-busy') === 'true') return;
      const restoreFocus = document.activeElement === initiatingButton;
      run.disabled = true;
      refresh.disabled = true;
      results.setAttribute('aria-busy', 'true');
      status.textContent = detailed ? 'Running overall analysis…' : 'Reading verified evidence…';
      try {
        const options = {signal: AbortSignal.timeout(detailed ? 120000 : 15000), cache: 'no-store'};
        if (detailed) Object.assign(options, {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({snapshot_id: current?.snapshot_id, detailed: true, force: true})
        });
        const response = await fetch('/api/overall-analysis', options);
        const report = await response.json();
        if (!response.ok) throw new Error(response.status === 409
          ? 'The analysis could not start. Refresh the evidence or retry when the other investigation finishes.'
          : 'The report could not be loaded (HTTP ' + response.status + ').');
        if (!report?.summary?.services || !Array.isArray(report.findings) ||
            !Array.isArray(report.recommendations) || !Array.isArray(report.limitations) ||
            !Array.isArray(report.analysis?.interpretations) || !report.detail) {
          throw new Error('The dashboard returned an invalid report.');
        }
        render(report);
        readAt = report.coverage?.read_at || report.read_at || new Date().toISOString();
        refresh.textContent = 'Refresh Evidence';
        const mode = report.provenance?.mode;
        const outcome = report.coverage?.status === 'stale' ? 'Evidence refreshed. The previous result is still displayed.' :
          report.cached ? 'Cached result loaded.' :
          mode === 'live_ollama' ? 'AI analysis completed with live Ollama.' :
          mode === 'local_fallback' ? 'Evidence summary loaded. AI analysis unavailable.' :
          'Evidence summary refreshed.';
        status.textContent = outcome;
      } catch (error) {
        const message = error.name === 'TimeoutError' ? 'The request timed out.'
          : error.name === 'SyntaxError' ? 'The dashboard returned an invalid report.'
          : error.name === 'TypeError' ? 'Could not reach the dashboard.' : error.message;
        status.textContent = message + (current ? ' Last successful data: ' + formatDate(readAt) + '. The previous report is still displayed.' : '');
        refresh.textContent = 'Retry evidence';
      } finally {
        run.disabled = false;
        refresh.disabled = false;
        results.setAttribute('aria-busy', 'false');
        if (restoreFocus && document.activeElement === document.body) initiatingButton.focus({preventScroll: true});
      }
    }

    run.addEventListener('click', () => load(true, run));
    refresh.addEventListener('click', () => load(false, refresh));
    load(false);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init, {once: true});
  else init();
})();
