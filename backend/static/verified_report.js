/* Retain the last verified report and provenance through temporary failures. */
(() => {
  'use strict';

  function initialize() {
    const report = document.getElementById('verifiedReportContent');
    const refresh = document.getElementById('refreshVerifiedReport');
    if (!report || !refresh) return;
    const status = document.createElement('p');
    status.id = 'hhVerifiedRefreshStatus';
    status.setAttribute('role', 'status');
    const provenance = document.createElement('p');
    provenance.id = 'hhVerifiedProvenance';
    refresh.after(status, provenance);
    let displayed = null;
    const format = value => {
      const stamp = new Date(value);
      return value && Number.isFinite(stamp.getTime())
        ? stamp.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC') : 'Unavailable';
    };
    const request = HHPanelRequests.create({
      pollMs: 10000,
      async read({signal}) {
        const value = await HHPanelRequests.json('/api/verified-report', {signal});
        if (value?.status !== 'success' || typeof value.report !== 'string') throw new Error('Invalid report');
        return value;
      },
      onState(state) {
        const busy = state.status === 'pending';
        refresh.disabled = busy;
        refresh.textContent = state.status === 'error' ? 'Retry verified findings' : 'Refresh Verified Findings';
        report.setAttribute('aria-busy', String(busy));
        const count = state.data?.event_count;
        HHPanelRequests.announce(status, HHPanelRequests.describe(state, {
          noun: 'verified findings', count: Number.isSafeInteger(count) ? `${count} recorded events` : undefined,
        }));
        if (state.status === 'ready' && state.data !== displayed) {
          displayed = state.data;
          report.textContent = displayed.report || 'No verified findings were returned.';
          const origin = displayed.provenance;
          provenance.textContent = origin
            ? `Deterministic · No model request made · Generated ${format(origin.generated_at)} · Evidence ${format(origin.evidence_at)}`
            : 'Deterministic · No model request made · SQLite evidence';
        } else if (state.status === 'error' && !displayed) {
          report.textContent = 'Verified findings have yet to be loaded.';
        }
      },
    });
    refresh.addEventListener('click', () => HHPanelRequests.preserveFocus(refresh, () => request.refresh({manual: true})));
    request.refresh();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', initialize, {once: true});
  else initialize();
})();
