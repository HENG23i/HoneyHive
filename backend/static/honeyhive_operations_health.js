(() => {
  'use strict';

  const names = {ssh: 'SSH', web: 'Web login', database: 'Database'};
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(window.location.hostname);
  const staleAfterSeconds = 120;
  const collectorStates = new Map([
    ['running', 'Running'], ['active', 'Active'], ['inactive', 'Degraded · Inactive'],
    ['failed', 'Degraded · Failed'], ['not found', 'Unavailable · Collector not found'],
    ['activating', 'Starting'], ['deactivating', 'Stopping'], ['reloading', 'Reloading'],
    ['maintenance', 'Maintenance'], ['unavailable', 'Unavailable'],
  ]);
  const containerStates = new Map([
    ['running', 'Running'], ['created', 'Created'], ['paused', 'Paused'], ['restarting', 'Restarting'],
    ['removing', 'Removing'], ['exited', 'Exited'], ['dead', 'Stopped'],
    ['not found', 'Unavailable · Container not found'], ['unavailable', 'Unavailable'],
  ]);
  const element = (tag, text, className) => {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (className) node.className = className;
    return node;
  };
  const parseTime = value => typeof value === 'string' ? Date.parse(value) : NaN;
  const localTime = new Intl.DateTimeFormat('en-MY', {
    timeZone: 'Asia/Kuala_Lumpur', dateStyle: 'medium', timeStyle: 'medium',
  });
  const amount = value => Number.isFinite(value) && value >= 0;
  const record = value => value && typeof value === 'object' && !Array.isArray(value);

  function date(value) {
    const time = parseTime(value);
    return Number.isFinite(time) ? localTime.format(time) + ' MYT' : 'Unknown';
  }

  function duration(seconds) {
    const units = [[86400, 'day'], [3600, 'hour'], [60, 'minute'], [1, 'second']];
    const [length, unit] = units.find(([length]) => seconds >= length) || units.at(-1);
    const count = Math.floor(seconds / length);
    return `${count} ${unit}${count === 1 ? '' : 's'}`;
  }

  function freshness(state) {
    if (!state?.data) {
      return state?.error ? 'Operational health sample unavailable.' : 'No operational health sample yet.';
    }
    const age = Math.floor((Date.now() - parseTime(state.data.checked_at)) / 1000);
    const label = state.stale || age >= staleAfterSeconds ? 'Stale sample' : age < 0 ? 'Sample age unknown' : 'Current sample';
    const elapsed = age < 0 ? 'The sample time is ahead of this browser’s clock' : `${duration(age)} old`;
    return `${label} · ${elapsed}${state.error ? ' · Last check failed' : ''}.`;
  }

  function appendFacts(parent, title, fields) {
    const section = element('section');
    const values = element('dl', undefined, 'soc-evidence-fields');
    for (const [label, value] of fields) values.append(element('dt', label), element('dd', String(value)));
    section.append(element('h4', title), values);
    parent.append(section);
  }

  function render(target, data) {
    const next = document.createDocumentFragment();
    const ollama = data.ollama || {};
    const resources = data.resources || {};
    const version = typeof ollama.version === 'string' && /^[A-Za-z0-9.+-]{1,40}$/.test(ollama.version)
      ? ollama.version : '';
    const reachability = ollama.status === 'reachable' ? ['Reachable', version].filter(Boolean).join(' · ')
      : ollama.status === 'unavailable' ? 'Unavailable' : 'Unknown';
    const memory = amount(resources.ram_used_mib) && amount(resources.ram_total_mib) &&
      resources.ram_total_mib > 0 && resources.ram_used_mib <= resources.ram_total_mib;
    appendFacts(next, 'VM and local services', [
      ['Sample time (VM clock)', date(data.checked_at)],
      ['Ollama API reachability', reachability],
      ['Model readiness', 'Unknown · This check reads the Ollama version only'],
      ['VM CPU utilization', amount(resources.cpu_percent) && resources.cpu_percent <= 100
        ? resources.cpu_percent + '%' : 'Unavailable'],
      ['VM memory in use', memory ? resources.ram_used_mib + ' of ' + resources.ram_total_mib + ' MiB' : 'Unavailable'],
      ['Evidence database (SQLite)', data.database === 'readable' ? 'Readable'
        : data.database === 'unavailable' ? 'Unavailable' : 'Unknown'],
    ]);
    for (const [key, label] of Object.entries(names)) {
      const collector = data.collectors?.[key] || {};
      const age = collector.event_age_seconds;
      appendFacts(next, label, [
        ['Collector (systemd)', collectorStates.get(collector.state) || 'Unknown'],
        ['Container (Docker)', containerStates.get(data.containers?.services?.[key]) || 'Unknown'],
        ['Latest logged successful collection', date(collector.last_success_at)],
        ['Newest stored event (SQLite)', date(collector.newest_event_at)],
        ['Stored event age at sample time', amount(age) ? duration(age)
          : Number.isFinite(age) ? 'Recorded time is ahead of the VM clock' : 'Unknown'],
        ['Newest capture in the log sample', date(collector.newest_capture_at)],
        ['Capture-to-store event time gap', amount(collector.lag_seconds) ? duration(collector.lag_seconds) : 'Unknown'],
      ]);
    }
    next.append(element('p', 'A quiet collector may have no recent success entry in the system journal. The gap compares capture log and SQLite event timestamps. Exact ingestion latency is unavailable because import time is not stored.', 'soc-note'));
    if (data.containers?.status !== 'available') {
      next.append(element('p', 'Docker status could not be read with the dashboard service’s existing access.', 'soc-note'));
    }
    target.replaceChildren(next);
  }

  function mount() {
    const view = document.getElementById('socView-operations');
    if (!view || document.getElementById('socOpsLocalHealth')) return;
    const panel = element('section', undefined, 'soc-limit-note');
    panel.id = 'socOpsLocalHealth';
    panel.append(element('h3', 'Local operational health'));
    const table = document.getElementById('socOpsTable');
    if (table) table.before(panel);
    else view.append(panel);
    if (!loopback) {
      panel.append(element('p', 'View private service and host telemetry from the SOC dashboard on Ubuntu localhost.'));
      return;
    }

    const form = element('form');
    const label = element('label', 'Local operations token ');
    const input = element('input');
    input.id = 'socOpsLocalToken';
    input.type = 'password';
    input.autocomplete = 'off';
    input.required = true;
    input.minLength = 32;
    input.maxLength = 128;
    label.append(input);
    const refresh = element('button', 'Check operational health', 'soc-secondary');
    refresh.type = 'submit';
    const status = element('p', undefined, 'soc-note');
    status.setAttribute('role', 'status');
    const age = element('p', freshness(), 'soc-note');
    age.id = 'socOpsHealthFreshness';
    const result = element('div');
    form.append(label, refresh);
    let token;
    let ageTimer;
    const requests = HHPanelRequests.create({
      timeoutMs: 9000,
      async read({signal}) {
        const supplied = token;
        token = undefined;
        const data = await HHPanelRequests.json('/api/operations-health', {
          signal, credentials: 'same-origin', redirect: 'error',
          headers: {'X-HoneyHive-Operations-Token': supplied},
        });
        if (!record(data) || !Number.isFinite(parseTime(data.checked_at)) ||
            ![data.collectors, data.resources, data.ollama, data.containers].every(record)) {
          HHPanelRequests.invalid();
        }
        return data;
      },
      onState(state) {
        const pending = state.status === 'pending';
        refresh.disabled = pending;
        refresh.textContent = state.status === 'error' ? 'Retry operational health' : 'Check operational health';
        result.setAttribute('aria-busy', String(pending));
        HHPanelRequests.announce(status, HHPanelRequests.describe(state, {noun: 'operational health'}));
        HHPanelRequests.announce(age, freshness(state));
        if (state.status === 'ready') {
          render(result, state.data);
          ageTimer ||= setInterval(() => HHPanelRequests.announce(age, freshness(requests.getState())), 15000);
        }
      },
    });
    form.addEventListener('submit', (event) => {
      event.preventDefault();
      if (refresh.disabled) return;
      token = input.value;
      input.value = '';
      HHPanelRequests.preserveFocus(refresh, () => requests.refresh({manual: true}));
    });
    panel.append(element('p', 'Enter the local token to take a read-only snapshot. Each check uses the token once.', 'soc-note'),
      form, status, age, result);
  }

  function initialize() {
    if (document.getElementById('socView-operations')) {
      mount();
      return;
    }
    // SOC builds its workspaces after the template and other dashboard scripts finish.
    const observer = new MutationObserver(() => {
      if (document.getElementById('socView-operations')) {
        observer.disconnect();
        mount();
      }
    });
    observer.observe(document.body, {childList: true, subtree: true});
    setTimeout(() => observer.disconnect(), 3000);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', initialize, {once: true});
  else initialize();
})();
