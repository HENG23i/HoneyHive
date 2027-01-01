/* HoneyHive session assistant. All evidence and model output are rendered as text. */
(() => {
  'use strict';
  const el = (tag, text, cls) => {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = String(text);
    if (cls) node.className = cls;
    return node;
  };
  const button = (text, run, cls) => {
    const b = el('button', text, cls); b.type = 'button'; b.addEventListener('click', run); return b;
  };
  const names = {ssh: 'SSH', web: 'Web', database: 'Database'};
  const provenanceLabels = {live_ollama: 'Live Ollama', cached: 'Cached', deterministic: 'Deterministic', local_fallback: 'Local fallback'};
  const sessionPrompts = [
    ['What happened?', 'Explain what happened in this selected session or attempt, using the recorded sequence and evidence.', 'answer'],
    ['Possible intent', 'What does the evidence suggest about the client\'s possible intent?', 'intent'],
    ['Did it succeed?', 'What succeeded or failed, and what is not established?', 'outcome'],
    ['What next?', 'What should I check next, and which evidence supports each check?', 'checks']
  ];
  const systemPrompts = [
    ['Activity overview', 'Summarize all honeypot activity.'],
    ['Improve security', 'How can I make my honeypot more secure?'],
    ['Look up an IP', 'What did IP ', 'draft']
  ];
  const sourcePrompts = [
    ['Failed logins', 'Show failed logins for this IP.'],
    ['Show timeline', 'Show an activity timeline for this IP.'],
    ['Captured commands', 'What SSH commands were captured from this IP?']
  ];
  const labels = {
    'cowrie.session.connect': 'SSH connection opened', 'cowrie.session.closed': 'SSH connection closed',
    'cowrie.login.success': 'Simulated SSH login accepted', 'cowrie.login.failed': 'SSH login failed',
    'cowrie.command.input': 'Command input captured', 'web.login.failed': 'Web login failed',
    'database.connection': 'Database connection opened', 'database.greeting.sent': 'Server greeting sent',
    'database.handshake.response': 'Client response received', 'database.handshake.parsed': 'Handshake parsed',
    'database.auth.rejected': 'Login rejected by simulation', 'database.connection.closed': 'Database connection closed',
    'database.handshake.unsupported': 'Unsupported handshake', 'database.handshake.malformed': 'Malformed handshake'
  };
  let dialog, sidebar, panel, service, search, list, listStatus, previous, next, selectedTitle,
    content, form, question, send, status, timeline, timelineList, conversation, welcome,
    suggestionBar, refresh, clear, evidenceButton, change, allActivity, timelineMeta, timelineFacts,
    timelineTitle, timelineHeading, timelineBody;
  let page = 0, hasMore = false, evidence = null, assessment = null, turns = [],
    generation = 0, listGeneration = 0, activeAbort = null, listAbort = null, busy = false,
    opener = null, evidenceOpener = null, requested = null, pendingReference = null, loadingSelection = false,
    activityContext = null, activityEvidence = null, drawerEvidence = null, chatState = null;
  const sameScope = (a, b) => a && b && ['service', 'kind', 'reference', 'source_ip'].every(k => a[k] === b[k]);
  const scopeOf = s => ({service: s.service, kind: s.kind, reference: s.reference, source_ip: s.source_ip});
  const time = (v, compact = false) => {
    const d = v ? new Date(v) : new Date(NaN);
    return Number.isNaN(d.getTime()) ? 'Time not recorded' : new Intl.DateTimeFormat('en-MY', {
      timeZone: 'Asia/Kuala_Lumpur', dateStyle: 'medium', timeStyle: compact ? 'short' : 'medium'
    }).format(d) + ' MYT';
  };
  const plural = (n, label) => `${n} ${label}${n === 1 ? '' : 's'}`;
  const shortRef = ref => ref.length > 12 ? ref.slice(0, 8) + '…' : ref;
  const activityWindow = hours => !hours ? 'All stored activity' : hours % 24 === 0 ? `Past ${plural(hours / 24, 'day')}` : `Past ${plural(hours, 'hour')}`;
  const activeEvidence = () => evidence || activityEvidence;
  const modelStatus = code => ({
    offline: 'AI unavailable. You can still ask for stored records.',
    busy: 'AI analysis is busy. You can still ask for stored records.',
    fallback: 'Recorded guidance is ready. You can ask a follow-up.',
    timeout: 'AI analysis reached its time limit. You can retry or review the records.',
    invalid_response: 'AI analysis did not return a usable answer. Review the records below.',
    input_too_large: 'This question is too long for analysis. Shorten it and try again.',
    request_failed: 'AI analysis could not complete the request. Try again later.'
  })[code] || 'AI unavailable.';
  function scrollWithin(container, target) {
    // scrollIntoView also scrolls hidden ancestors and can push the fixed composer/header away.
    container.scrollTop += target.getBoundingClientRect().top - container.getBoundingClientRect().top - 16;
  }
  function controls() {
    const waiting = busy || loadingSelection || Boolean(pendingReference);
    send.disabled = waiting;
    question.disabled = waiting;
    suggestionBar.querySelectorAll('button').forEach(b => b.disabled = waiting);
    refresh.hidden = !evidence && !pendingReference;
    refresh.disabled = loadingSelection;
    clear.disabled = conversation.childElementCount <= 1 && !busy;
    allActivity.hidden = !evidence && !activityContext && !loadingSelection && !pendingReference;
    const snapshot = activeEvidence();
    evidenceButton.hidden = !snapshot?.events.length;
    evidenceButton.textContent = snapshot ? `Evidence (${snapshot.loaded_events})` : 'Evidence';
    form.setAttribute('aria-busy', String(busy));
  }
  function invalidate() { generation++; activeAbort?.abort(); activeAbort = null; busy = false; }
  function selectionState() {
    for (const b of list.children) {
      const selected = sameScope(b.scope, requested);
      b.classList.toggle('is-selected', Boolean(selected));
      if (b.tagName === 'BUTTON') b.setAttribute('aria-pressed', String(Boolean(selected)));
    }
  }
  function resetConversation() {
    turns = []; chatState = null; question.value = ''; conversation.replaceChildren(welcome);
    welcome.hidden = false; suggestionBar.hidden = false;
  }
  function canReplaceConversation(label) {
    return (!turns.length && conversation.childElementCount <= 1 && !question.value.trim() && !busy) ||
      window.confirm(label + ' will clear this conversation and any unsent question. Continue?');
  }
  function setComposer(title, description, placeholder, suggestions) {
    welcome.querySelector('h3').textContent = title;
    welcome.querySelector('p').textContent = description;
    question.placeholder = placeholder;
    suggestionBar.replaceChildren();
    for (const [name, prompt, focus = 'answer'] of suggestions) {
      const b = button(name, () => {
        if (focus === 'draft') {
          question.value = prompt;
          question.focus({preventScroll: true});
          question.setSelectionRange(prompt.length, prompt.length);
        } else ask(prompt, focus);
      }, 'hhchat-prompt');
      b.dataset.prompt = focus;
      suggestionBar.append(b);
    }
  }
  function renderActivityHeader() {
    const source = activityContext?.source_ip;
    selectedTitle.textContent = source ? `Source ${source}` : 'All activity';
    change.textContent = 'Choose a session';
    const serviceLabel = names[activityContext?.service] || 'SSH, Web and Database';
    content.replaceChildren(el('p', `${serviceLabel} · ${activityWindow(activityContext?.hours)}`, 'hhchat-note'));
    if (source) {
      setComposer('Ask about this source', 'Review recorded login attempts, command inputs, and activity across services.',
        'Ask about this source…', sourcePrompts);
    } else {
      setComposer('Investigate your honeypot', 'Ask how HoneyHive works, request security guidance, or look up recorded activity. You can follow up in the same conversation.',
        'Ask about activity, an IP address, or security…', systemPrompts);
    }
  }
  function clearContext() {
    invalidate();
    evidence = null; assessment = null; requested = null; pendingReference = null; loadingSelection = false;
    activityContext = null; activityEvidence = null; drawerEvidence = null;
    if (timeline.open) timeline.close();
    timelineList.replaceChildren(); timelineMeta.replaceChildren(); timelineFacts.replaceChildren();
    renderActivityHeader();
    resetConversation();
    status.textContent = 'Ready.';
    selectionState(); controls();
  }
  function showEvidence(ref, snapshot = activeEvidence(), facts = snapshot === evidence ? assessment : null) {
    if (!snapshot?.events.length) return;
    if (drawerEvidence !== snapshot) renderDrawer(snapshot, facts);
    if (!timeline.open) {
      evidenceOpener = document.activeElement;
      timeline.showModal();
    }
    for (const row of timelineList.children) row.classList.toggle('is-highlighted', row.dataset.citation === ref);
    const target = [...timelineList.children].find(row => row.dataset.citation === ref);
    if (target) {
      target.focus({preventScroll: true});
      scrollWithin(timelineBody, target);
    } else {
      timelineBody.scrollTop = 0;
      timeline.querySelector('button').focus({preventScroll: true});
    }
  }
  function cite(refs, host, snapshot, facts) {
    const valid = [...new Set(refs || [])].filter(ref => snapshot?.events.some(e => e.citation === ref));
    if (!valid.length) return;
    const citations = el('span', undefined, 'hhchat-citations');
    citations.append(el('span', 'Evidence', 'hhchat-sr-only'));
    for (const ref of valid) {
      const b = button(ref, () => showEvidence(ref, snapshot, facts), 'hhchat-citation');
      b.setAttribute('aria-label', 'Show evidence ' + ref); citations.append(b);
    }
    host.append(citations);
  }
  function paragraph(item, host, snapshot, facts) {
    const p = el('p', item.text);
    if (item.text.includes('\n')) p.style.whiteSpace = 'pre-line';
    cite(item.citations, p, snapshot, facts);
    host.append(p);
  }
  function section(title, items, host, snapshot, facts) {
    const box = el('section'); box.append(el('h4', title));
    for (const item of items) paragraph(item, box, snapshot, facts);
    host.append(box);
  }
  function summary(e) {
    const count = kind => e.events.filter(row => row.event_type === kind).length;
    if (e.scope.service === 'web') return {
      label: count('web.login.failed') ? 'Login failed' : 'Outcome unknown',
      text: 'One recorded Web attempt. This does not establish a wider browser session or a repeated attack.'
    };
    if (e.scope.service === 'ssh') {
      const good = count('cowrie.login.success'), bad = count('cowrie.login.failed'), commands = count('cowrie.command.input');
      return {
        label: good ? 'Simulated login accepted' : bad ? 'Login failed in loaded evidence' : 'Login outcome unknown',
        text: `${plural(commands, 'command input')} recorded. ${good ? 'Simulated access does not establish real host compromise.' : 'Available records do not establish successful access.'}`
      };
    }
    const outcome = e.database?.outcome;
    return {
      label: ({simulated_rejection: 'Login rejected by simulation', closed_before_response: 'Closed before response',
        outcome_not_recorded: 'Outcome not recorded'})[outcome] || 'Review recorded outcome',
      text: outcome === 'simulated_rejection' ? 'Password validity was not tested. SQL execution is not established.' :
        'Available handshake records do not establish successful authentication or SQL execution.'
    };
  }
  function renderEvidence(data) {
    evidence = data.evidence; assessment = data.assessment;
    loadingSelection = false;
    const s = evidence.scope, brief = summary(evidence);
    selectedTitle.textContent = `${names[s.service]} ${s.service === 'web' ? 'login attempt' : s.kind === 'session' ? 'session' : 'observation'}`;
    content.replaceChildren();
    const heading = el('div', undefined, 'hhchat-brief-heading');
    heading.append(el('strong', brief.label, 'hhchat-outcome'));
    const user = evidence.events.find(e => typeof e.username === 'string' && e.username.length)?.username;
    if (user) { const u = el('span', 'User: ' + user, 'hhchat-user'); u.title = user; heading.append(u); }
    const meta = el('p', `${time(evidence.first_seen, true)} · ${plural(evidence.loaded_events, 'event')}`, 'hhchat-note');
    const source = el('span', 'Source: ' + (s.source_ip || 'not recorded'), 'hhchat-source'); source.title = source.textContent; meta.append(source);
    content.append(heading, el('p', brief.text, 'hhchat-brief-text'), meta,
      el('p', s.reference, 'hhchat-note'));
    const partial = evidence.truncated || evidence.metadata_unavailable || (s.service === 'database' && !evidence.database?.lifecycle_complete);
    if (partial) {
      const note = evidence.truncated ? `Partial evidence: earliest ${evidence.loaded_events} of ${evidence.total_events} events loaded.` :
        evidence.metadata_unavailable ? `Metadata unavailable for ${plural(evidence.metadata_unavailable, 'event')}.` : 'Partial or legacy lifecycle; some stages are not recorded.';
      content.append(button(note + ' View limits', () => showEvidence(), 'hhchat-coverage'));
    }
    setComposer('What would you like to understand?',
      'Ask about this session, or enter an IP address to search across services.', 'Ask about this session…', sessionPrompts);
    dialog.classList.remove('hhchat-choosing'); change.textContent = 'Change selection';
    selectionState(); controls();
  }
  function drillDown(selection) {
    if (!canReplaceConversation('Changing evidence')) return;
    if (timeline.open) timeline.close();
    service.value = selection.service;
    search.value = selection.reference.slice(0, 128);
    page = 0;
    loadList();
    loadEvidence(scopeOf(selection));
  }
  function renderDrawer(snapshot, facts) {
    drawerEvidence = snapshot;
    const scope = snapshot.scope;
    const report = scope.kind === 'source' || scope.kind === 'system';
    timelineTitle.textContent = report ? 'Activity evidence' : 'Session evidence';
    timelineHeading.textContent = report ? 'Example records' : 'Recorded sequence';
    timelineMeta.replaceChildren();
    const dl = el('dl');
    const scopeRows = report ? [['Selection', scope.kind === 'source' ? `Source ${scope.source_ip}` : 'All activity'],
      ['Time range', activityWindow(scope.hours)]] : [['Selection', names[scope.service]],
      ['Full reference', scope.reference], ['Recorded source', scope.source_ip || 'Not recorded']];
    if (report && scope.service) scopeRows.push(['Service', names[scope.service]]);
    for (const [label, value] of [...scopeRows, ['First event', time(snapshot.first_seen)],
      ['Last event', time(snapshot.last_seen)], ['Coverage', `${snapshot.loaded_events} of ${snapshot.total_events} ${report ? 'matching events shown' : 'events loaded'}`]]) {
      dl.append(el('dt', label), el('dd', value));
    }
    timelineMeta.append(dl);
    timelineFacts.replaceChildren();
    timelineFacts.hidden = !facts;
    if (facts) {
      timelineFacts.append(el('summary', 'Recorded assessment & limits'));
      section('What happened', [facts.what_happened], timelineFacts, snapshot, facts);
      section('Recorded outcome', [facts.success], timelineFacts, snapshot, facts);
      section('Starting interpretation', [facts.intent], timelineFacts, snapshot, facts);
      section('Starting checks', facts.next_checks, timelineFacts, snapshot, facts);
      for (const limit of facts.limitations) timelineFacts.append(el('p', limit, 'hhchat-note'));
    }
    timelineFacts.open = false;
    timelineList.replaceChildren();
    for (const e of snapshot.events) {
      const row = el('li'); row.dataset.citation = e.citation; row.tabIndex = -1;
      row.append(el('strong', `${e.citation} · ${labels[e.event_type] || e.event_type}`), el('p', time(e.timestamp), 'hhchat-note'));
      if (scope.kind === 'system' && e.source_ip) row.append(el('p', `Source ${e.source_ip}`, 'hhchat-note'));
      if (e.command) row.append(el('pre', e.command, 'hhchat-command'));
      else if (e.username) row.append(el('p', 'Username: ' + e.username));
      if (e.requested_database) row.append(el('p', 'Requested database: ' + e.requested_database));
      const fields = el('details'); fields.append(el('summary', 'Record details & full reference'), el('pre', JSON.stringify(e, null, 2)));
      row.append(fields);
      if (report && e.selection) {
        const label = e.selection.service === 'web' ? 'Open Web attempt' : `Open ${names[e.selection.service] || 'record'} evidence`;
        row.append(button(label, () => drillDown(e.selection), 'hhchat-quiet hhchat-row-open'));
      }
      timelineList.append(row);
    }
  }
  async function jsonFetch(url, options) {
    const r = await fetch(url, {cache: 'no-store', ...options}); let data;
    try {
      data = await r.json();
    } catch (error) {
      if (error.name === 'AbortError') throw error;
      const message = r.status === 504 ? 'The dashboard timed out' :
        r.ok ? 'The dashboard returned an unreadable response' : 'The dashboard could not complete the request';
      const failure = new Error(`${message} (HTTP ${r.status}).`);
      failure.canUseFallback = r.ok || [500, 502, 503, 504].includes(r.status);
      throw failure;
    }
    if (!r.ok) {
      const failure = new Error(data?.error || `The dashboard could not complete the request (HTTP ${r.status}).`);
      failure.canUseFallback = data?.code === 'chat_internal' || [502, 504].includes(r.status);
      throw failure;
    }
    return data;
  }
  function sendQuestion(body, signal) {
    return jsonFetch('/api/session-chat/ask', {method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-HoneyHive-Chat': '1'},
      body: JSON.stringify(body), signal});
  }
  async function loadEvidence(selection) {
    clearContext(); requested = selection; loadingSelection = true; selectionState(); controls();
    const current = generation; const requestAbort = new AbortController(); activeAbort = requestAbort;
    status.textContent = 'Reading selected evidence…';
    try {
      const data = await jsonFetch('/api/session-chat/evidence?' + new URLSearchParams(selection), {signal: requestAbort.signal});
      if (current !== generation) return;
      renderEvidence(data); status.textContent = 'Ready. Ask about this selection.';
      // Keep the compact summary visible; focusing the textarea must not scroll the whole dialog.
      selectedTitle.focus({preventScroll: true});
    } catch (e) {
      if (current === generation && e.name !== 'AbortError') {
        requested = null;
        status.textContent = e.message; listStatus.textContent = e.message;
      }
    } finally {
      if (current === generation) { loadingSelection = false; selectionState(); controls(); }
    }
  }
  async function loadReference(reference, analyze = false) {
    clearContext();
    pendingReference = reference;
    loadingSelection = true;
    selectedTitle.textContent = names[reference.service] + (reference.service === 'web' ? ' login attempt' : ' session');
    content.replaceChildren(el('p', reference.reference, 'hhchat-note'));
    change.textContent = 'Choose a session';
    status.textContent = 'Reading selected evidence…';
    controls();
    const current = generation;
    const requestAbort = new AbortController();
    activeAbort = requestAbort;
    const timer = setTimeout(() => requestAbort.abort(), 12000);
    try {
      const data = await jsonFetch('/api/session-chat/reference?' + new URLSearchParams(reference), {signal: requestAbort.signal});
      if (current !== generation) return;
      const scope = data.evidence?.scope;
      if (!scope || scope.service !== reference.service || scope.reference !== reference.reference ||
          (reference.source_ip && scope.source_ip !== reference.source_ip) || !data.assessment ||
          !/^[a-f0-9]{64}$/.test(data.evidence.fingerprint || '') || !Array.isArray(data.evidence.events)) {
        throw new Error('The dashboard returned an inconsistent session selection.');
      }
      requested = scopeOf(scope);
      renderEvidence(data);
      pendingReference = null;
      status.textContent = 'Ready. Ask about this selection.';
      selectedTitle.focus({preventScroll: true});
    } catch (error) {
      if (current === generation) {
        status.textContent = requestAbort.signal.aborted ? 'Session evidence timed out. Use Refresh to retry.' : error.message;
      }
    } finally {
      clearTimeout(timer);
      if (current === generation) { activeAbort = null; loadingSelection = false; controls(); }
    }
    if (current === generation && analyze && evidence) ask('Analyze this stored session.');
  }
  async function loadList() {
    listAbort?.abort(); listAbort = new AbortController(); const current = ++listGeneration;
    listStatus.textContent = 'Loading evidence…'; list.replaceChildren(); previous.disabled = true; next.disabled = true;
    try {
      const data = await jsonFetch('/api/session-chat/sessions?' + new URLSearchParams({service: service.value, search: search.value, limit: 20, offset: page * 20}), {signal: listAbort.signal});
      if (current !== listGeneration) return;
      hasMore = data.has_more; previous.disabled = page === 0; next.disabled = !hasMore;
      listStatus.textContent = `${plural(data.total, service.value === 'web' ? 'attempt' : 'group')} · page ${page + 1}`;
      if (!data.sessions.length) list.append(el('p', 'No matches. Try a source IP or a shorter reference.', 'hhchat-note'));
      for (const s of data.sessions) {
        const b = button('', () => {
          if (sameScope(requested, s) && evidence) {
            dialog.classList.remove('hhchat-choosing');
            selectedTitle.focus({preventScroll: true});
          } else if (canReplaceConversation('Changing evidence')) loadEvidence(scopeOf(s));
        }, 'hhchat-selection'); b.scope = scopeOf(s);
        b.title = `${s.reference} · ${s.source_ip || 'Source not recorded'}`;
        b.append(el('strong', time(s.last_seen, true)), el('span', s.source_ip || 'Source not recorded', 'hhchat-row-source'),
          el('small', `${plural(s.event_count, 'event')} · ${s.kind === 'session' ? 'Session' : 'Ref'} ${shortRef(s.reference)}`));
        list.append(b);
      }
      selectionState();
    } catch (e) { if (current === listGeneration && e.name !== 'AbortError') listStatus.textContent = e.message; }
  }
  function history() {
    let n = 0; const chosen = [];
    for (const t of turns.slice(-3).reverse()) {
      const row = {question: t.question.slice(0, 600), answer: t.answer.slice(0, 1200)};
      const len = row.question.length + row.answer.length; if (n + len > 2400) break;
      n += len; chosen.unshift(row);
    }
    return chosen;
  }
  function renderProvenance(reply, host) {
    const info = reply.provenance || {};
    const label = provenanceLabels[info.mode] || 'Provenance unavailable';
    const original = provenanceLabels[info.original_mode];
    host.append(el('span', info.mode === 'cached' && original ? `${label} · ${original}` : label, 'hhchat-message-label'));
    const details = el('details', undefined, 'hhchat-extra');
    details.append(el('summary', 'Provenance and evidence limits'));
    const values = [
      (info.mode === 'deterministic' || info.original_mode === 'deterministic') && 'No model request was made.',
      info.model && `Model: ${info.model}${info.model_attempted ? '' : ' (skipped)'}`,
      info.model_version && `Model version: ${info.model_version}`,
      info.generated_at && 'Generated: ' + time(info.generated_at),
      info.evidence_at && 'Latest evidence: ' + time(info.evidence_at),
      info.evidence_read_at && 'Evidence read: ' + time(info.evidence_read_at),
      info.evidence_snapshot_id && 'Evidence snapshot: ' + info.evidence_snapshot_id,
      info.response_id && 'Response ID: ' + info.response_id,
      Number.isFinite(info.cache_age_seconds) && 'Cache age: ' + info.cache_age_seconds + ' seconds',
      info.fallback_reason && 'Fallback reason: ' + info.fallback_reason.replaceAll('_', ' ')
    ].filter(Boolean);
    for (const value of values) details.append(el('p', value, 'hhchat-note'));
    for (const limit of reply.evidence_limitations || []) details.append(el('p', limit, 'hhchat-note'));
    if (!reply.evidence && !info.evidence_at) details.append(el('p', 'No recorded evidence attached.', 'hhchat-note'));
    host.append(details);
  }
  function renderReport(reply, host) {
    const snapshot = reply.evidence;
    const labels = {'From stored evidence': 'Verified Evidence', 'Local AI': 'AI Analysis',
      'Evidence-based recommendations': 'Security Recommendations'};
    const label = labels[reply.label] || reply.label || (snapshot ? 'Verified Evidence' : 'Guidance');
    host.append(el('span', label, 'hhchat-message-label'));
    renderProvenance(reply, host);
    paragraph(reply.answer, host, snapshot);
    if (reply.sections?.length) {
      const sections = el('div', undefined, 'hhchat-report-sections');
      const controls = reply.sections.filter(group => ['Preventive hardening', 'Incident response'].includes(group.title));
      for (const group of reply.sections) {
        if (controls.includes(group)) {
          if (group !== controls[0]) continue;
          const box = el('section'); box.append(el('h4', 'Security Recommendations'));
          for (const category of controls) {
            box.append(el('strong', category.title));
            for (const item of category.items) paragraph(item, box, snapshot);
          }
          sections.append(box);
        } else {
          section(group.title === 'Local AI interpretation' ? 'AI Analysis' : group.title, group.items, sections, snapshot);
        }
      }
      host.append(sections);
    }
    if (reply.note) {
      host.append(el('p', reply.note, 'hhchat-note'));
    }
    if (reply.comparison) {
      const comparison = el('section', undefined, 'hhchat-report-sections');
      comparison.append(el('h4', 'Wider comparison'));
      renderReport(reply.comparison, comparison);
      host.append(comparison);
    }
    const details = (reply.sections || []).map(group => `${group.title}: ${group.items.map(item => item.text).join(' ')}`);
    return [reply.answer.text, ...details].join('\n');
  }
  function renderReply(reply, host, focus, snapshot) {
    if (reply.context || reply.sections) return renderReport(reply, host);
    const ai = reply.ai_status === 'completed';
    const grounded = reply.ai_status === 'evidence_based';
    const facts = reply.assessment;
    const main = focus === 'intent' ? [reply.possible_intent] : focus === 'checks' ? reply.next_checks :
      [ai || grounded ? reply.answer : facts.what_happened];
    host.append(el('span', grounded ? 'Verified Evidence' : ai ? 'AI Analysis' : 'AI Unavailable', 'hhchat-message-label'));
    renderProvenance(reply, host);
    for (const item of main) paragraph(item, host, snapshot, facts);
    const extra = el('details', undefined, 'hhchat-extra'); extra.append(el('summary', 'More context & checks'));
    const seen = new Set(main.map(x => x.text));
    for (const [title, items] of [['Answer', ai || grounded ? [reply.answer] : []], ['Possible intent', [reply.possible_intent]], ['Next checks', reply.next_checks]]) {
      const distinct = items.filter(item => { if (seen.has(item.text)) return false; seen.add(item.text); return true; });
      if (distinct.length) section(title, distinct, extra, snapshot, facts);
    }
    const references = reply.model_event_references || [];
    extra.append(el('p', grounded ? 'Calculated from this selection’s stored events.' : ai ? `The model received ${references.length} of ${snapshot.loaded_events} loaded events. Check its interpretation against those records.` :
      `Model status: ${reply.ai_status}. These starting points use recorded evidence. Try again when the local model is available.`, 'hhchat-note'));
    if (reply.context_trimmed) extra.append(el('p', 'Some history or events were omitted to fit the local model. All loaded records remain in Evidence.', 'hhchat-note'));
    if (reply.note) extra.append(el('p', reply.note, 'hhchat-note'));
    host.append(extra);
    return main.map(x => x.text).join(' ');
  }
  function adoptActivityContext(reply) {
    const context = reply.context;
    if (!reply.evidence || !context || !['source', 'system'].includes(context.kind)) return;
    const nextContext = {kind: context.kind, hours: context.hours ?? null};
    if (context.kind === 'source') nextContext.source_ip = context.source_ip;
    if (context.service) nextContext.service = context.service;
    const subjectChanged = Boolean(evidence) || activityContext?.source_ip !== nextContext?.source_ip;
    const rangeChanged = activityContext?.hours !== nextContext.hours || activityContext?.service !== nextContext.service;
    evidence = null; assessment = null; requested = null;
    activityContext = nextContext;
    if (reply.evidence || subjectChanged || rangeChanged) activityEvidence = reply.evidence || null;
    if (subjectChanged) {
      turns = [];
      suggestionBar.hidden = false;
    }
    if (subjectChanged || rangeChanged) renderActivityHeader();
    selectionState();
  }
  function reportedSession(reply) {
    if (reply.selected_session === undefined) return null;
    const selection = reply.selected_session;
    const snapshot = selection?.evidence;
    if (!snapshot || !['session', 'event'].includes(snapshot.scope?.kind) ||
        !sameScope(snapshot.scope, reply.context) || !sameScope(snapshot.scope, reply.evidence?.scope) ||
        !/^[a-f0-9]{64}$/.test(snapshot.fingerprint || '') || snapshot.fingerprint !== reply.evidence?.fingerprint ||
        !Array.isArray(snapshot.events) || !selection.assessment) {
      throw new Error('The dashboard returned an inconsistent session selection.');
    }
    return selection;
  }
  async function ask(value, focus = 'answer') {
    const q = value.trim(); if (busy || loadingSelection || pendingReference || !q) return;
    if (q.length > 600) { status.textContent = 'Keep your question under 600 characters.'; return; }
    const session = evidence;
    const requestScope = session?.scope || activityContext;
    const fingerprint = session?.fingerprint || null;
    busy = true; controls();
    const requestAbort = new AbortController(); activeAbort = requestAbort;
    const current = generation;
    welcome.hidden = true; suggestionBar.hidden = true;
    const exchange = el('article', undefined, 'hhchat-exchange');
    const user = el('div', undefined, 'hhchat-question'); user.append(el('span', 'You', 'hhchat-sr-only'), el('p', q));
    const answer = el('div', undefined, 'hhchat-reply');
    answer.append(el('p', 'Working on your question…', 'hhchat-thinking'));
    exchange.append(user, answer); conversation.append(exchange); scrollWithin(conversation, exchange);
    status.textContent = 'Working on your question…';
    const timeout = setTimeout(() => requestAbort.abort(), 55000);
    const body = {scope: requestScope, fingerprint, question: q, history: history(), chat_state: chatState};
    try {
      let reply;
      try {
        reply = await sendQuestion(body, requestAbort.signal);
      } catch (error) {
        const timedOut = error.name === 'AbortError' && requestAbort.signal.aborted;
        if (current !== generation || (!timedOut && !error.canUseFallback)) throw error;
        clearTimeout(timeout);
        const fallbackAbort = new AbortController(); activeAbort = fallbackAbort;
        const fallbackTimer = setTimeout(() => fallbackAbort.abort(), 8000);
        status.textContent = 'Loading recorded guidance…';
        try {
          reply = await sendQuestion({...body, fallback_only: true}, fallbackAbort.signal);
        } catch (_) {
          throw error;
        } finally {
          clearTimeout(fallbackTimer);
        }
      }
      if (current !== generation) return;
      const reported = reportedSession(reply);
      if (session && !reported && (!reply.context || !['system', 'source'].includes(reply.context.kind)) &&
          reply.evidence?.fingerprint !== fingerprint) throw new Error('Evidence changed. Use Refresh before asking again.');
      answer.replaceChildren();
      const displayed = renderReply(reply, answer, focus, reply.evidence || session);
      if (reported) {
        if (!sameScope(session?.scope, reported.evidence.scope)) turns = [];
        activityContext = null; activityEvidence = null;
        requested = scopeOf(reported.evidence.scope);
        service.value = requested.service;
        renderEvidence(reported);
      } else {
        if (!reply.retain_finding) adoptActivityContext(reply);
      }
      chatState = typeof reply.chat_state === 'string' ? reply.chat_state : null;
      turns.push({question: q, answer: displayed}); question.value = '';
      status.textContent = reply.ai_status === 'completed' ? 'AI analysis ready. You can ask a follow-up.' :
        reply.ai_status === 'evidence_based' ? 'Ready for a follow-up.' : modelStatus(reply.ai_status);
      scrollWithin(conversation, answer);
    } catch (e) {
      if (current === generation) {
        const message = e.name === 'AbortError' ? 'The dashboard did not reply in time. Try the question again.' : e.message;
        answer.replaceChildren(el('p', message, 'hhchat-error'));
        status.textContent = message;
      }
    } finally {
      clearTimeout(timeout);
      if (current === generation) { activeAbort = null; busy = false; controls(); question.focus({preventScroll: true}); }
    }
  }
  function open(selection = {}) {
    init();
    const explicitSelection = Boolean(selection.service || selection.search || selection.reference || selection.exactReference);
    if (explicitSelection && !canReplaceConversation('Changing evidence')) return;
    if (!dialog.open) { opener = document.activeElement; dialog.showModal(); }
    if (!explicitSelection) {
      if (!list.childElementCount) loadList();
      selectedTitle.focus({preventScroll: true});
      return;
    }
    clearContext();
    dialog.classList.remove('hhchat-choosing');
    service.value = ['ssh', 'web', 'database'].includes(selection.service) ? selection.service : 'ssh';
    search.value = selection.search || ''; page = 0; loadList();
    if (typeof selection.exactReference === 'string' && selection.exactReference.length) {
      const reference = {service: service.value, reference: selection.exactReference};
      if (selection.source_ip) reference.source_ip = selection.source_ip;
      loadReference(reference, true);
    } else if (selection.reference && selection.kind && typeof selection.source_ip === 'string') loadEvidence(scopeOf({...selection, service: service.value}));
    else if (selection.service || selection.search) {
      dialog.classList.add('hhchat-choosing');
      search.focus({preventScroll: true});
    } else selectedTitle.focus({preventScroll: true});
  }
  function init() {
    if (dialog) return;
    dialog = el('dialog'); dialog.id = 'hhSessionChat'; dialog.setAttribute('aria-labelledby', 'hhChatTitle');
    const header = el('header', undefined, 'hhchat-header'), heading = el('div');
    const title = el('h2', 'HoneyHive assistant'); title.id = 'hhChatTitle';
    heading.append(title, el('p', 'This conversation stays in this tab.', 'hhchat-note'));
    const headerActions = el('div', undefined, 'hhchat-header-actions');
    headerActions.append(button('Close', () => dialog.close(), 'hhchat-quiet'));
    header.append(heading, headerActions);
    const layout = el('div', undefined, 'hhchat-layout'); sidebar = el('aside'); sidebar.setAttribute('aria-label', 'Choose evidence');
    service = el('select'); service.id = 'hhChatService';
    for (const [v, n] of [['ssh', 'SSH sessions'], ['web', 'Web login attempts'], ['database', 'Database sessions']]) { const o = el('option', n); o.value = v; service.append(o); }
    const sl = el('label', 'Browse sessions'); sl.htmlFor = service.id;
    search = el('input'); search.id = 'hhChatSearch'; search.maxLength = 128; search.placeholder = 'Source IP or reference';
    const searchLabel = el('label', 'Find evidence', 'hhchat-sr-only'); searchLabel.htmlFor = search.id;
    const filter = el('form'), searchRow = el('div', undefined, 'hhchat-search');
    const find = el('button', 'Find'); find.type = 'submit'; searchRow.append(search, find);
    filter.append(sl, service, searchLabel, searchRow);
    filter.addEventListener('submit', e => { e.preventDefault(); page = 0; loadList(); });
    service.addEventListener('change', () => { search.value = ''; page = 0; loadList(); });
    listStatus = el('p', '', 'hhchat-note'); listStatus.id = 'hhChatListStatus'; listStatus.setAttribute('role', 'status');
    list = el('div'); list.id = 'hhChatSelections';
    previous = button('Previous', () => { if (page) { page--; loadList(); } }, 'hhchat-quiet');
    next = button('Next', () => { if (hasMore) { page++; loadList(); } }, 'hhchat-quiet');
    const pagination = el('div', undefined, 'hhchat-pagination'); pagination.append(previous, next);
    const back = button('Back to conversation', () => dialog.classList.remove('hhchat-choosing'), 'hhchat-back');
    back.addEventListener('click', () => selectedTitle.focus({preventScroll: true}));
    sidebar.append(back, filter, listStatus, list, pagination);
    panel = el('main', undefined, 'hhchat-main');
    const selection = el('div', undefined, 'hhchat-selection-header'), selectionRow = el('div', undefined, 'hhchat-selection-title');
    selectedTitle = el('h3'); selectedTitle.id = 'hhChatSelection'; selectedTitle.tabIndex = -1;
    change = button('Change selection', () => { dialog.classList.add('hhchat-choosing'); search.focus(); }, 'hhchat-change');
    change.title = 'Choose another record. Selecting it will clear this conversation.';
    selectionRow.append(selectedTitle, change);
    const toolbar = el('div', undefined, 'hhchat-toolbar');
    allActivity = button('All activity', () => {
      if (!canReplaceConversation('Switching to all activity')) return;
      clearContext();
      dialog.classList.remove('hhchat-choosing');
      selectedTitle.focus({preventScroll: true});
    }, 'hhchat-quiet');
    allActivity.title = 'Start a conversation about all services';
    evidenceButton = button('Evidence', () => showEvidence()); evidenceButton.id = 'hhChatEvidenceButton';
    refresh = button('Refresh', () => {
      if (!canReplaceConversation('Refreshing evidence')) return;
      if (pendingReference) loadReference(pendingReference);
      else if (evidence) loadEvidence(evidence.scope);
    }, 'hhchat-quiet'); refresh.title = 'Reload selected evidence and clear this conversation';
    clear = button('Clear chat', () => {
      if (!canReplaceConversation('Clearing the chat')) return;
      invalidate(); resetConversation(); controls(); status.textContent = 'Chat cleared. Ready for a new question.';
    }, 'hhchat-quiet');
    toolbar.append(allActivity, evidenceButton, refresh, clear);
    content = el('div'); content.id = 'hhChatAssessment'; selection.append(selectionRow, content, toolbar);
    welcome = el('div', undefined, 'hhchat-welcome'); welcome.append(el('h3'), el('p'));
    conversation = el('div'); conversation.id = 'hhChatConversation'; conversation.setAttribute('role', 'log'); conversation.setAttribute('aria-label', 'HoneyHive conversation');
    form = el('form'); form.id = 'hhChatForm';
    suggestionBar = el('div', undefined, 'hhchat-prompts');
    question = el('textarea'); question.id = 'hhChatQuestion'; question.maxLength = 600; question.rows = 2;
    const qlabel = el('label', 'Question for HoneyHive', 'hhchat-sr-only'); qlabel.htmlFor = question.id;
    send = el('button', 'Send'); send.type = 'submit'; send.id = 'hhChatSend';
    const composer = el('div', undefined, 'hhchat-composer'); composer.append(qlabel, question, send);
    status = el('p', '', 'hhchat-note'); status.id = 'hhChatStatus'; status.setAttribute('role', 'status');
    form.append(suggestionBar, composer, status);
    form.addEventListener('submit', e => { e.preventDefault(); ask(question.value); });
    question.addEventListener('keydown', e => { if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); ask(question.value); } });
    panel.append(selection, conversation, form); layout.append(sidebar, panel); dialog.append(header, layout);
    timeline = el('dialog'); timeline.id = 'hhChatEvidence'; timeline.setAttribute('aria-labelledby', 'hhChatEvidenceTitle');
    const evidenceHeader = el('header', undefined, 'hhchat-header');
    timelineTitle = el('h2', 'Evidence'); timelineTitle.id = 'hhChatEvidenceTitle';
    evidenceHeader.append(timelineTitle, button('Back to chat', () => timeline.close(), 'hhchat-quiet'));
    timelineBody = el('div', undefined, 'hhchat-evidence-body');
    timelineMeta = el('div'); timelineFacts = el('details'); timelineList = el('ol'); timelineHeading = el('h3');
    timelineBody.append(timelineMeta, timelineFacts, timelineHeading, timelineList);
    timeline.append(evidenceHeader, timelineBody); dialog.append(timeline); document.body.append(dialog);
    timeline.addEventListener('close', e => {
      e.stopPropagation();
      // Native dialog restores focus. Do not steal it if the user has already begun typing.
      if (dialog.open && evidenceOpener?.isConnected && timeline.contains(document.activeElement)) evidenceOpener.focus({preventScroll: true});
    });
    dialog.addEventListener('close', e => { if (e.target !== dialog || dialog.open) return; invalidate(); listAbort?.abort(); listGeneration++; if (timeline.open) timeline.close(); if (opener?.isConnected) opener.focus({preventScroll: true}); });
    clearContext();
  }
  function launch() {
    init(); const host = document.getElementById('fastInvestigateBtn')?.parentElement;
    if (host && !document.getElementById('hhChatLaunch')) { const b = button('Ask HoneyHive', () => open()); b.id = 'hhChatLaunch'; host.append(b); }
  }
  window.HHSessionChat = Object.freeze({open, button: selection => button('Investigate this ' + (selection.service === 'web' ? 'attempt' : 'session'), () => open(selection))});
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', launch); else launch();
})();
