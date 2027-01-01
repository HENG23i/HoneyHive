/* HoneyHive SOC 1.0.0 — read-only presentation model. No requests or timers. */
(() => {
  'use strict';
  if (window.HHSOC) return;
  const state = new Map();
  const scalar = v => typeof v === 'string' || typeof v === 'number' ? String(v) : '—';
  const number = v => typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : null;
  const safeEvent = value => {
    const e = value && typeof value === 'object' ? value : {};
    const safe = {};
    for (const key of ['timestamp','src_ip','service','eventid','username','command','risk','session_id','source_event_id']) safe[key] = scalar(e[key]);
    safe.password = '[REDACTED]';
    return Object.freeze(safe);
  };
  const timestamp = e => typeof e.timestamp === 'string' ? Date.parse(e.timestamp) : NaN;
  function orderEvents(events, order) {
    const out = events.slice();
    const risk = e => ({high:3,medium:2,low:1}[String(e.risk).toLowerCase()] || 0);
    if (order === 'newest' || order === 'oldest') out.sort((a,b) => {
      const x = timestamp(a), y = timestamp(b);
      if (!Number.isFinite(x)) return Number.isFinite(y) ? 1 : 0;
      if (!Number.isFinite(y)) return -1;
      return order === 'newest' ? y-x : x-y;
    });
    else if (order === 'risk') out.sort((a,b) => risk(b)-risk(a));
    else if (order === 'service') out.sort((a,b) => scalar(a.service).localeCompare(scalar(b.service)));
    return out;
  }
  function limitTime(events, period, now = Date.now()) {
    const duration = {'24h':86400000,'7d':604800000,'30d':2592000000}[period];
    if (!duration) return events.slice();
    return events.filter(e => {const t=timestamp(e);return Number.isFinite(t) && t >= now-duration && t <= now;});
  }
  function publish(kind, data, receivedAt = new Date().toISOString()) {
    let safe = data;
    if (kind === 'events') {
      safe = {events:Array.isArray(data?.events) ? data.events.map(safeEvent) : [], summary:{}};
      for (const key of ['total','ssh','web','database','high','medium','low','unknown']) safe.summary[key]=number(data?.summary?.[key]);
    }
    if (kind === 'charts') {
      safe = {visual:data.series ? data : null,period:scalar(data?.period),total_events:number(data?.total_events),
        timeline:Array.isArray(data?.timeline)?data.timeline.map(b=>({label:scalar(b.label),count:number(b.count)})):[],
        service_counts:data?.service_counts || {},risk_counts:data?.risk_counts || {}};
    }
    state.set(kind, {status:'ready',data:safe,receivedAt,error:null});
    document.dispatchEvent(new CustomEvent('honeyhive:soc-data',{detail:{kind}}));
  }
  function fail(kind, error) {
    const previous=state.get(kind);
    state.set(kind,{status:'error',data:previous?.data || null,receivedAt:previous?.receivedAt || null,error:scalar(error?.message || error)});
    document.dispatchEvent(new CustomEvent('honeyhive:soc-data',{detail:{kind}}));
  }
  function begin(kind, {discard = false} = {}) {
    const previous = state.get(kind);
    state.set(kind, {status:'pending',data:discard ? null : previous?.data || null,
      receivedAt:discard ? null : previous?.receivedAt || null,error:null});
    document.dispatchEvent(new CustomEvent('honeyhive:soc-data',{detail:{kind}}));
  }
  function serviceState({investigation, details, requests}) {
    const status = ['pending','error','ready'].find(value =>
      Object.values(requests).some(item => item.status === value)) || 'idle';
    const readings = Object.values(requests).map(item => item.receivedAt).filter(Boolean).sort();
    const publicStates = Object.fromEntries(Object.entries(requests).map(([key, item]) =>
      [key, {status: item.status, receivedAt: item.receivedAt, error: item.error, stale: item.stale}]));
    state.set('services', {status, data:{investigation, details, requests:publicStates},
      receivedAt:readings.at(-1) || null, error:status==='error'?'Service evidence request failed.':null});
    document.dispatchEvent(new CustomEvent('honeyhive:soc-data',{detail:{kind:'services'}}));
  }
  window.HHSOC = Object.freeze({safeEvent,scalar,number,orderEvents,limitTime,begin,publish,fail,serviceState,
    get:kind=>state.get(kind) || {status:'pending',data:null,receivedAt:null,error:null}});
})();
