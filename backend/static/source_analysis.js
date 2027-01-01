document.addEventListener('DOMContentLoaded', () => {
  'use strict';
  const root = document.getElementById('hhSources');
  const status = document.getElementById('hhSourceStatus');
  const rows = document.getElementById('hhSourceRows');
  const note = document.getElementById('hhSourceNote');
  if (!root || !status || !rows || !note) return;
  status.setAttribute('role', 'status');
  const refresh = document.createElement('button');
  refresh.id = 'hhSourceRefresh';
  refresh.type = 'button';
  refresh.textContent = 'Refresh source analysis';
  status.before(refresh);
  let displayedSignature;

  function render(data) {
    const signature = JSON.stringify(data.sources);
    if (displayedSignature !== signature) {
      const replacement = document.createDocumentFragment();
      for (const source of data.sources) {
        const row = document.createElement('tr');
        const services = source.services || {};
        const values = [
          source.recorded_ip, source.classification, source.events, services.ssh ?? 0,
          services.web ?? 0, services.database ?? 0, source.original_client_verified
            ? 'Verified' : 'Not verified', source.public_ip ? 'Public' : 'Non-public',
        ];
        for (const value of values) {
          const cell = document.createElement('td');
          cell.textContent = String(value ?? '-');
          cell.style.padding = '10px';
          row.appendChild(cell);
        }
        replacement.append(row);
      }
      rows.replaceChildren(replacement);
      displayedSignature = signature;
    }
    note.textContent = (typeof data.note === 'string' ? data.note + ' ' : '') +
      'Non-public addresses cannot be used for public geographic attribution.';
  }

  const request = HHPanelRequests.create({
    pollMs: 15000,
    async read({signal}) {
      const data = await HHPanelRequests.json('/api/source-summary', {signal});
      if (!Array.isArray(data?.sources) || !Number.isSafeInteger(data.total_events) || data.total_events < 0 ||
          !Number.isSafeInteger(data.distinct_recorded_ips) || data.distinct_recorded_ips < 0 ||
          !data.sources.every(source => source && typeof source.recorded_ip === 'string')) {
        throw new Error('Invalid source response');
      }
      return data;
    },
    onState(state) {
      const busy = state.status === 'pending';
      refresh.disabled = busy;
      refresh.textContent = state.status === 'error' ? 'Retry source analysis' : 'Refresh source analysis';
      rows.setAttribute('aria-busy', String(busy));
      let count;
      if (state.status === 'ready') {
        const data = state.data;
        const verified = data.sources.filter(source => source.original_client_verified === true).length;
        count = `${data.total_events} recorded events · ${data.distinct_recorded_ips} recorded IPs · ${verified} verified original client IPs`;
        render(data);
        document.dispatchEvent(new Event('honeyhive:source-read'));
      }
      status.textContent = HHPanelRequests.describe(state, {noun: 'source analysis', count});
      if (state.status === 'error' && !state.data) rows.replaceChildren();
    },
  });
  refresh.addEventListener('click', () => request.refresh({manual: true}));
  request.refresh();
});
