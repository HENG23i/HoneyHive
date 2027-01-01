/* A panel owns one request loop and retains successful data by selection key. */
(() => {
  'use strict';

  const retryDelays = [1000, 2000, 4000, 8000, 16000, 30000];
  class RequestError extends Error {}

  function invalid() {
    throw new RequestError('The dashboard returned an invalid response.');
  }

  async function json(url, options = {}) {
    const response = await fetch(url, {cache: 'no-store', ...options});
    if (!response.ok) {
      const status = response.status;
      throw new RequestError(Number.isInteger(status) && status >= 400 && status < 600
        ? `The request failed (HTTP ${status}).` : 'The request failed.');
    }
    try {
      return await response.json();
    } catch (error) {
      if (options.signal?.aborted) throw error;
      return invalid();
    }
  }

  function create({read, onState = () => {}, key = '', pollMs = 0, timeoutMs = 12000, retry = false}) {
    const snapshots = new Map();
    let selected = key;
    let timer, running, queued, stopped = false, failures = 0;
    let state = {
      key, status: 'idle', data: null, receivedAt: null, error: null, stale: false, manual: false, retryInMs: 0,
    };

    function publish(status, {manual = false, error = null, retryInMs = 0} = {}) {
      const snapshot = snapshots.get(selected);
      state = {
        key: selected, status, data: snapshot?.data ?? null, receivedAt: snapshot?.receivedAt ?? null,
        error, stale: Boolean(error && snapshot), manual, retryInMs,
      };
      onState(state);
      return state;
    }

    function schedule(delay, callback) {
      clearTimeout(timer);
      timer = setTimeout(() => {
        timer = undefined;
        callback();
      }, delay);
    }

    function auto(delay) {
      schedule(delay, () => {
        if (document.hidden) auto(delay);
        else refresh();
      });
    }

    function backoff() {
      const base = retryDelays[Math.min(failures - 1, retryDelays.length - 1)];
      const variation = (Math.random() - 0.5) * 0.24;
      return Math.min(30000, Math.round(base * (1 + variation)));
    }

    async function run(job) {
      const controller = new AbortController();
      job.controller = controller;
      const timeout = setTimeout(() => controller.abort(), timeoutMs);
      try {
        const data = await read({signal: controller.signal, key: job.key});
        if (controller.signal.aborted) throw new Error('Aborted');
        if (job.cancelled || stopped) return;
        snapshots.delete(job.key);
        snapshots.set(job.key, {data, receivedAt: new Date().toISOString()});
        if (snapshots.size > 8) snapshots.delete(snapshots.keys().next().value);
        failures = 0;
        publish('ready', {manual: job.manual});
        if (pollMs) auto(pollMs);
      } catch (error) {
        if (job.cancelled || stopped) return;
        failures++;
        const reason = controller.signal.aborted ? 'The request timed out.' :
          error instanceof RequestError ? error.message : 'The request failed.';
        const retryInMs = pollMs || retry ? backoff() : 0;
        publish('error', {manual: job.manual, error: reason, retryInMs});
        if (retryInMs) auto(retryInMs);
      } finally {
        clearTimeout(timeout);
        running = null;
        job.settle(state);
        start();
      }
    }

    function start() {
      if (stopped || running || !queued?.start) return;
      running = queued;
      queued = null;
      void run(running);
    }

    function queue(delayMs, manual, keepError) {
      const job = {key: selected, manual, cancelled: false, start: !delayMs};
      job.done = new Promise(resolve => { job.settle = resolve; });
      queued = job;
      publish('pending', {manual, error: keepError ? state.error : null});
      if (delayMs) schedule(delayMs, () => { job.start = true; start(); });
      else start();
      return job.done;
    }

    function refresh({manual = false} = {}) {
      if (stopped) return Promise.resolve(state);
      if (running && !running.cancelled) {
        if (manual && !running.manual) {
          running.manual = true;
          publish('pending', {manual, error: state.error});
        }
        return running.done;
      }
      clearTimeout(timer);
      if (queued) {
        queued.manual ||= manual;
        queued.start = true;
        publish('pending', {manual: queued.manual, error: state.error});
        const done = queued.done;
        start();
        return done;
      }
      return queue(0, manual, true);
    }

    function cancel() {
      clearTimeout(timer);
      if (queued) queued.settle(state);
      queued = null;
      if (running) {
        running.cancelled = true;
        running.controller.abort();
      }
    }

    return Object.freeze({
      refresh,
      select(next, {delayMs = 0} = {}) {
        if (stopped) return Promise.resolve(state);
        if (next === selected) return refresh({manual: true});
        cancel();
        selected = next;
        failures = 0;
        return queue(delayMs, true, false);
      },
      stop() { stopped = true; cancel(); },
      getState() { return state; },
    });
  }

  function when(value) {
    return value ? value.replace('T', ' ').replace(/\.\d+Z$/, ' UTC') : 'unknown';
  }

  function announce(region, message) {
    if (region && region.textContent !== message) region.textContent = message;
  }

  async function preserveFocus(button, action, fallback = button) {
    const focused = document.activeElement === button;
    try {
      return await action();
    } finally {
      const active = document.activeElement;
      if (focused && (active === document.body || active === button)) {
        const target = [button, fallback].find(control => control?.isConnected && !control.disabled &&
          !control.hidden && control.getClientRects().length);
        if (target !== active) target?.focus({preventScroll: true});
      }
    }
  }

  function describe(state, {noun = 'data', count} = {}) {
    if (state.error) {
      const retained = state.receivedAt ? ` Last successful data from ${when(state.receivedAt)} remains visible.` : '';
      if (state.status === 'pending' && state.manual) return `Retrying ${noun}…${retained}`;
      return `Could not refresh ${noun}. ${state.error}${retained}`;
    }
    if (state.status === 'pending') return `Refreshing ${noun}…`;
    if (state.status !== 'ready') return '';
    const records = Number.isInteger(count) ? ` ${count} records loaded.` :
      typeof count === 'string' && count ? ` ${count} loaded.` : '';
    return `${noun.charAt(0).toUpperCase() + noun.slice(1)} refreshed.${records} Read ${when(state.receivedAt)}.`;
  }

  window.HHPanelRequests = Object.freeze({announce, create, describe, invalid, json, preserveFocus, when});
})();
