(() => {
  'use strict';
  const el = (tag, text) => {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    return node;
  };
  const names = {ssh:'SSH', web:'Web', database:'Database'};
  const date = value => new Date(value).toLocaleString('en-GB', {timeZone:'Asia/Kuala_Lumpur'}) + ' MYT';
  function mount(view) {
    if (document.getElementById('hhAttempts')) return;
    const requests = window.HHPanelRequests;
    const panel = el('section'), header = el('div'), title = el('h2','Repeated activity');
    panel.id = 'hhAttempts';
    const range = el('select'), refresh = el('button','Refresh activity'), status = el('p'), body = el('div');
    range.setAttribute('aria-label','Repeated activity period');
    for (const [value,label] of [['24h','Last 24 hours'],['7d','Last 7 days'],['30d','Last 30 days'],['all','All history']])
      range.add(new Option(label,value));
    refresh.type = 'button';
    status.setAttribute('role','status');
    header.append(title,range,refresh);
    panel.append(header,status,body);
    view.prepend(panel);
    let shown = '';
    function display(state) {
      refresh.disabled = state.status === 'pending';
      status.textContent = state.error
        ? state.error + (state.receivedAt ? ' Showing the last successful read from '+date(state.receivedAt)+'.' : ' No results available.')
        : state.data ? 'Last successful read · '+date(state.data.read_at) : 'Reading recorded activity…';
      const d = state.data;
      const fingerprint = d ? JSON.stringify([d.period,d.rules,d.findings,d.total_findings,d.excluded,d.eligible_records]) : '';
      if (shown === fingerprint) return;
      shown = fingerprint;
      const opened = new Set([...body.querySelectorAll('details[open]')].map(n=>n.dataset.group));
      body.replaceChildren();
      if (!d) return;
      const r = d.rules;
      body.append(el('p', 'Review '+r.failed_logins+' or more rejected logins for any service, or '+r.connection_starts+
        ' or more SSH or Database connection starts, from one recorded address within '+r.window_seconds+' seconds.'));
      body.append(el('strong', d.total_findings ? 'Showing '+d.findings.length+' of '+d.total_findings+' matching groups'
        : d.eligible_records ? 'No group reached the thresholds.' : 'No eligible records in this period.'));
      const skipped = Object.entries(d.excluded).map(([k,v])=>v+' '+k.replaceAll('_',' '));
      body.append(el('p',d.eligible_records+' eligible records. '+(skipped.length?'Excluded counts (invalid dates checked across history) · '+skipped.join(', ')+'. ':'')+
        'The list shows the largest matching interval per source, service and category. A connection and its login may appear in separate groups. Shared addresses and authorised tests can also produce repeats.'));
      for (const f of d.findings) {
        const group = el('details'), label = f.category==='failed_logins'?'rejected logins':'connection starts';
        group.dataset.group = JSON.stringify([f.service,f.origin,f.source_ip,f.category]);
        group.open = opened.has(group.dataset.group);
        group.append(el('summary', names[f.service]+' · '+f.source_ip+' · '+f.count+' '+label));
        if (f.origin) group.append(el('p',f.origin==='MariaDB'?'MariaDB audit':'Other database observations may include simulated rejections.'));
        group.append(el('p',date(f.first_seen)+' to '+date(f.last_seen)),
          el('p','Compare these times with authorised activity and trusted ingress logs. Showing the last '+f.evidence.length+' of '+f.count+' matching records.'));
        const list = el('ol');
        for (const e of f.evidence) {
          const item = el('li');
          item.append(el('strong',e.event_type),el('div',date(e.timestamp)),
            el('div','Event ID · '+e.source_event_id));
          if (e.session_id) item.append(el('div','Session · '+e.session_id));
          list.append(item);
        }
        group.append(list);
        body.append(group);
      }
    }
    const request = requests.create({key:range.value,read:async ({key,signal})=>{
      const data=await requests.json('/api/repeated-attempts?period='+encodeURIComponent(key),{signal});
      if (data?.period!==key || !data.rules || !data.excluded || !Number.isInteger(data.total_findings) ||
          !Number.isInteger(data.eligible_records) || !Array.isArray(data.findings) ||
          !data.findings.every(f=>Array.isArray(f?.evidence) && f.evidence.every(e=>e?.source_event_id))) requests.invalid();
      return data;
    },onState:display});
    let due=0;
    function update(manual=false) {
      if (!manual && (view.hidden || document.hidden || Date.now()<due)) return;
      due=Date.now()+30000;
      request.refresh({manual}).then(s=>{if(s.error)due=Date.now()+60000});
    }
    range.onchange=()=>{due=Date.now()+30000;request.select(range.value)};
    refresh.onclick=()=>update(true);
    new MutationObserver(()=>update()).observe(view,{attributes:true,attributeFilter:['hidden']});
    document.addEventListener('visibilitychange',()=>update());
    setInterval(()=>update(),5000);
    update();
  }
  function start() {
    const find=()=>document.getElementById('socView-monitoring');
    if (find()) return mount(find());
    const observer=new MutationObserver(()=>{if(find()){observer.disconnect();mount(find())}});
    observer.observe(document.body,{childList:true,subtree:true});
  }
  if (document.readyState==='loading') document.addEventListener('DOMContentLoaded',start);
  else start();
})();
