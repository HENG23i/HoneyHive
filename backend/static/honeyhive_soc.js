/* HoneyHive SOC workspace 1.0.0. Layout and evidence presentation only. */
(() => {
 'use strict';
 const $=id=>document.getElementById(id), M=window.HHSOC;
 const el=(tag,text,cls)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=String(text);if(cls)n.className=cls;return n;};
 const store={get(k){try{return localStorage.getItem(k)}catch(_){return null}},set(k,v){try{localStorage.setItem(k,v)}catch(_){}}};
 function button(text,callback,cls='soc-button'){const b=el('button',text,cls);b.type='button';if(callback)b.addEventListener('click',callback);return b;}
 function icon(name){
  const paths={overview:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',monitoring:'M3 5h18 M3 12h18 M3 19h18 M7 3v4 M16 10v4 M10 17v4',services:'M4 4h16v6H4z M4 14h16v6H4z M7 7h.1 M7 17h.1',intelligence:'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0 M3 12h18 M12 3c5 5 5 13 0 18 M12 3c-5 5-5 13 0 18',investigation:'M11 3l2.1 5.9L19 11l-5.9 2.1L11 19l-2.1-5.9L3 11l5.9-2.1z M19 17v5 M16.5 19.5h5',operations:'M3 12h4l3-7 4 14 3-7h4',menu:'M4 6h16 M4 12h16 M4 18h16'};
  const s=document.createElementNS('http://www.w3.org/2000/svg','svg');s.setAttribute('viewBox','0 0 24 24');s.setAttribute('fill','none');s.setAttribute('stroke','currentColor');s.setAttribute('stroke-width','1.5');s.setAttribute('aria-hidden','true');const p=document.createElementNS(s.namespaceURI,'path');p.setAttribute('d',paths[name]||paths.overview);s.append(p);return s;
 }
 function init(){
  if(document.documentElement.dataset.hhSocBoot)return;
  document.documentElement.dataset.hhSocBoot='starting';
  const launcher=$('socStartupStatus')||el('section',undefined,'soc-startup');
  if(!launcher.id){launcher.id='socStartupStatus';launcher.setAttribute('role','status');document.body.prepend(launcher);}
  store.set('honeyhive.soc.view.v1','soc');
  try{const url=new URL(location.href);url.searchParams.set('hh_view','soc');history.replaceState(history.state,'',url.href);}catch(_){}
  try{
   build(launcher);
   document.documentElement.dataset.hhSocBoot='ready';
   document.documentElement.classList.add('hh-soc-ready');
   window.dispatchEvent?.(new Event('resize'));
  }catch(err){
   document.documentElement.dataset.hhSocBoot='failed';
   document.documentElement.classList.remove('hh-soc-ready');
   const partial=$('socShell');if(partial)partial.hidden=true;
   launcher.hidden=false;launcher.setAttribute('role','alert');
   launcher.replaceChildren(el('h1','HoneyHive'),el('p','The SOC workspace could not load. Reload to try again.'),button('Reload SOC',()=>location.reload()));
   console.error('SOC initialization:',err);
  }
 }
 function build(launcher){
  const panels=[...document.querySelectorAll('body > details.hh-panel')];
  const outer=id=>panels.find(p=>p.contains($(id)));
  const original={charts:outer('hhCharts'),events:outer('attackTable'),sources:outer('hhSources'),ai:$('unifiedInvestigation'),sessions:outer('sessionTable'),alerts:outer('agentAlertTable'),verified:outer('verifiedReportContent'),legacy:outer('aiReport')};
  const title=document.querySelector('body > h1'),subtitle=document.querySelector('body > .subtitle'),cards=document.querySelector('body > .cards');
  const actions=[...document.querySelectorAll('body > button')];
  const ids=['totalEvents','sshCount','webCount','databaseCount','highRisk','mediumRisk','lowRisk','hhAgentTabs'];
  if(!M||!title||!cards||Object.values(original).some(x=>!x)||ids.some(id=>!$(id)))throw new Error('Expected SOC dashboard structure missing. Reload the workspace.');
  document.documentElement.classList.add('hh-soc');document.documentElement.lang=document.documentElement.lang||'en';launcher.hidden=true;
  let viewport=document.querySelector('meta[name=viewport]');if(!viewport){viewport=el('meta');viewport.name='viewport';document.head.append(viewport)}viewport.content='width=device-width,initial-scale=1';
  const shell=el('div',undefined,'soc-shell');shell.id='socShell';document.body.insertBefore(shell,launcher.nextSibling);
  const skip=el('a','Skip to workspace','soc-skip');skip.href='#socMain';document.body.prepend(skip);
  const sidebar=el('aside',undefined,'soc-sidebar');const main=el('main',undefined,'soc-main');main.id='socMain';main.tabIndex=-1;shell.append(sidebar,main);if(subtitle){subtitle.hidden=true;main.append(subtitle);}
  const brand=el('div',undefined,'soc-brand');brand.append(el('span','H','soc-brand-mark'));
  const bcopy=el('div',undefined,'soc-brand-copy');bcopy.append(el('strong','HoneyHive'),el('span','SECURITY WORKSPACE'));brand.append(bcopy);sidebar.append(brand);
  const nav=el('nav',undefined,'soc-nav');nav.setAttribute('aria-label','Main workspaces');sidebar.append(el('p','WORKSPACE','soc-nav-caption'),nav);
  const sideFooter=el('div',undefined,'soc-side-footer');sideFooter.append(el('span','EVIDENCE FIRST','soc-nav-caption'),el('p','Observations, not assumptions.','soc-side-note'));
  sidebar.append(sideFooter);
  const views=new Map(),navButtons=new Map();const items=[['overview','Overview','Security overview'],['monitoring','Attack monitoring','Attack monitoring'],['services','Honeypot services','Honeypot services'],['intelligence','Threat intelligence','Threat intelligence & geolocation'],['investigation','AI analysis','Overall AI Analysis & Recommendation'],['operations','System operations','System operations']];
  const top=el('header',undefined,'soc-topbar'),headingBox=el('div',undefined,'soc-page-heading');
  const collapse=button('',()=>{const c=shell.classList.toggle('soc-nav-collapsed');collapse.setAttribute('aria-expanded',String(!c));store.set('honeyhive.soc.sidebar.v1',c?'collapsed':'expanded');resizeMap();},'soc-icon-button');collapse.append(icon('menu'));collapse.setAttribute('aria-label','Toggle navigation');collapse.setAttribute('aria-expanded','true');collapse.id='socNavToggle';
  title.textContent='Security overview';title.id=title.id||'socPageTitle';headingBox.append(el('p','HONEYHIVE / OVERVIEW','soc-breadcrumb'),title);top.append(collapse,headingBox);
  const searchForm=el('form',undefined,'soc-global-search');const search=el('input');search.id='socSearch';search.type='search';search.placeholder='Search IP, user or command';search.setAttribute('aria-label','Search loaded event evidence');
  const searchButton=button('Search',null,'soc-search-button');searchButton.type='submit';searchForm.append(search,searchButton);top.append(searchForm);
  const rangeBox=el('label',undefined,'soc-range');rangeBox.append(el('span','Chart range'));rangeBox.append($('hhChartPeriod'));top.append(rangeBox);
  const refresh=actions.find(b=>(b.getAttribute('onclick')||'').includes('loadAttacks'));refresh.textContent='Refresh events';refresh.title='Refresh event records and all-history summary only';refresh.id=refresh.id||'socRefreshEvents';top.append(refresh);
  if(window.HHSessionChat){const ask=button('Ask HoneyHive',()=>window.HHSessionChat.open());ask.id='hvAsk';top.append(ask)}
  main.append(top);
  const scopeBar=el('div',undefined,'soc-scope-bar');const status=el('span','Awaiting event API response','soc-feed-status');status.id='socFeedStatus';scopeBar.append(status,el('span','Recorded activity'));main.append(scopeBar);
  const eventRefreshStatus=$('hhEventRefreshStatus');if(eventRefreshStatus)scopeBar.append(eventRefreshStatus);
  const eventRetry=$('hhEventRetry');if(eventRetry)scopeBar.append(eventRetry);
  const kpi=cards;kpi.classList.add('soc-kpi');kpi.setAttribute('aria-label','All-history recorded activity');
  const specs=[['totalEvents','Recorded events','all'],['sshCount','SSH','ssh'],['webCount','Web login','web'],['databaseCount','Database','database'],['highRisk','High risk','high'],['mediumRisk','Medium risk','medium'],['lowRisk','Low risk','low']];
  specs.forEach(([id,label,filter])=>{const card=$(id).closest('.card');card.classList.add('soc-kpi-item');card.dataset.metric=id;card.querySelector('p').textContent=label;
   const link=button('View evidence',()=>{filterEvents(filter);},'soc-kpi-link');link.setAttribute('aria-label','View '+label.toLowerCase()+' evidence');card.append(link);kpi.append(card);});
  main.append(kpi);const scope=el('p','All-history totals · The selected time range applies to charts.','soc-strip-note');main.append(scope);
  const pages=el('div',undefined,'soc-pages');main.append(pages);
  items.forEach(([key,label,pageTitle],i)=>{
   const page=el('section',undefined,'soc-workspace');page.id='socView-'+key;page.dataset.view=key;page.setAttribute('aria-labelledby','socPageTitle');page.hidden=key!=='overview';pages.append(page);views.set(key,page);
   const b=button('',()=>show(key),'soc-nav-link');b.dataset.workspace=key;b.title=label;b.append(icon(key),el('span',label));nav.append(b);navButtons.set(key,b);
  });
  if(store.get('honeyhive.soc.sidebar.v1')==='collapsed'){shell.classList.add('soc-nav-collapsed');collapse.setAttribute('aria-expanded','false');}
  function resizeMap(){requestAnimationFrame(()=>window.dispatchEvent(new Event('resize')));}
  let active='overview';
  function show(key){
   if(!views.has(key))return;active=key;
   views.forEach((view,k)=>view.hidden=k!==key);navButtons.forEach((b,k)=>{if(k===key)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current');});
   title.textContent=items.find(i=>i[0]===key)[2];headingBox.querySelector('p').textContent='HONEYHIVE / '+items.find(i=>i[0]===key)[1].toUpperCase();rangeBox.hidden=key!=='overview';
   store.set('honeyhive.soc.workspace.v1',key);resizeMap();
   if(window.innerWidth<740)window.scrollTo({top:0,behavior:'instant'});
  }
  function mount(panel,dest,titleText,collapsible=false){
   panel.classList.add('soc-existing');panel.open=!collapsible;panel.style.removeProperty('display');
   const summary=panel.querySelector(':scope > summary');if(titleText)summary.textContent=titleText;if(!collapsible)summary.classList.add('soc-existing-heading');
   dest.append(panel);return panel;
  }
  function sectionHeading(parent,titleText,description,action){const h=el('div',undefined,'soc-section-heading');const text=el('div');text.append(el('h2',titleText));if(description)text.append(el('p',description));h.append(text);if(action)h.append(action);parent.append(h);return h;}
  function filterEvents(filter,query){
   $('attackServiceFilter').value=['ssh','web','database'].includes(filter)?filter:'all';$('attackRiskFilter').value=['high','medium','low'].includes(filter)?filter:'all';
   $('attackSearch').value=query||'';search.value=query||'';$('attackSearch').dispatchEvent(new Event('input'));show('monitoring');
  }
  searchForm.addEventListener('submit',e=>{e.preventDefault();$('attackSearch').value=search.value;$('attackSearch').dispatchEvent(new Event('input'));show('monitoring');});
  $('attackSearch').addEventListener('input',()=>search.value=$('attackSearch').value);
  document.addEventListener('keydown',e=>{if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'&&!document.querySelector('dialog[open]')){e.preventDefault();search.focus();}});
  // OVERVIEW: one continuous workspace, no dashboard-card grid.
  const overview=views.get('overview');sectionHeading(overview,'Honeypot activity','Inspect the evidence behind changes in activity.');
  const overviewGrid=el('div',undefined,'soc-overview-grid');overview.append(overviewGrid);
  const chartArea=el('section',undefined,'soc-chart-area'),recentArea=el('aside',undefined,'soc-recent-area');overviewGrid.append(chartArea,recentArea);mount(original.charts,chartArea,'Activity timeline');
  const oldLabel=$('hhCharts').querySelector('label[for=hhChartPeriod]');if(oldLabel)oldLabel.hidden=true;
  const timeline=$('hhChartTimeline'),timelineSection=timeline.parentElement,chart=el('div',undefined,'soc-trend');chart.id='socTrend';
  timeline.before(chart);const buckets=el('details',undefined,'soc-buckets');buckets.append(el('summary','View exact returned buckets'),timeline);timelineSection.append(buckets);
  timelineSection.classList.add('soc-timeline-main');$('hhChartServices').parentElement.classList.add('soc-distribution');$('hhChartRisks').parentElement.classList.add('soc-distribution');
  sectionHeading(recentArea,'Recent observations','Newest records in the latest event response');const recentList=el('div',undefined,'soc-recent-list');recentList.id='socRecent';recentArea.append(recentList);
  recentArea.append(button('Explore all returned events →',()=>show('monitoring'),'soc-link-button'));
  const overviewBottom=el('div',undefined,'soc-overview-bottom');overview.append(overviewBottom);
  const sourceBrief=el('section',undefined,'soc-source-brief');sectionHeading(sourceBrief,'Source context','Addresses do not identify people',button('Open intelligence →',()=>show('intelligence'),'soc-link-button'));const sourceList=el('div');sourceList.id='socSourcesBrief';sourceBrief.append(sourceList);overviewBottom.append(sourceBrief);
  const aiBrief=el('section',undefined,'soc-ai-brief');sectionHeading(aiBrief,'AI analysis',null,button('Open AI analysis →',()=>show('investigation'),'soc-link-button'));overviewBottom.append(aiBrief);
  // MONITORING: original search/filter/pagination remain the owners of event rendering.
  const monitoring=views.get('monitoring');sectionHeading(monitoring,'Unified event explorer','Search and time filters apply to records returned by /api/attacks—not an assumed server-side archive.');mount(original.events,monitoring,null);original.events.querySelector(':scope > summary').hidden=true;
  const eventNotice=el('p',undefined,'soc-data-note');eventNotice.id='socEventNotice';$('attackFilters').before(eventNotice);
  function selectControl(id,label,options){const wrap=el('label',undefined,'soc-filter-label');wrap.append(el('span',label));const select=el('select');select.id=id;for(const [value,text] of options){const o=el('option',text);o.value=value;select.append(o)}wrap.append(select);return [wrap,select];}
  const [timeWrap,timeFilter]=selectControl('socEventPeriod','Loaded-record period',[['all','All returned records'],['24h','Last 24 hours'],['7d','Last 7 days'],['30d','Last 30 days']]);
  const [sortWrap,sort]=selectControl('socEventSort','Order',[['original','API order'],['newest','Newest first'],['oldest','Oldest first'],['risk','Risk: high to low'],['service','Service A–Z']]);
  $('attackFilters').append(timeWrap,sortWrap);
  const applyOrder=()=>{window.HoneyHiveEventView.setOptions({period:timeFilter.value,sort:sort.value});for(const th of $('attackTable').closest('table').querySelectorAll('th'))th.removeAttribute('aria-sort');const index={newest:0,oldest:0,service:2,risk:7}[sort.value];if(index!==undefined)$('attackTable').closest('table').querySelectorAll('th')[index].setAttribute('aria-sort',sort.value==='oldest'||sort.value==='service'?'ascending':'descending');};
  timeFilter.addEventListener('change',applyOrder);sort.addEventListener('change',applyOrder);
  const headers=$('attackTable').closest('table').querySelectorAll('th');
  [[0,'Timestamp','newest'],[2,'Service','service'],[7,'Risk','risk']].forEach(([i,label,value])=>{const b=button(label+' ↕',()=>{sort.value=i===0&&sort.value==='newest'?'oldest':value;applyOrder();},'soc-sort-heading');headers[i].replaceChildren(b);});
  [['attackSearch','Search recorded events'],['attackServiceFilter','Filter by service'],['attackRiskFilter','Filter by risk']].forEach(([id,label])=>$(id).setAttribute('aria-label',label));
  const clearFilters=button('Clear filters',()=>{timeFilter.value='all';sort.value='original';filterEvents('all');applyOrder();},'soc-text-button');$('attackFilters').append(clearFilters);
  // Evidence drawer: frozen display snapshot, no raw credentials or executable HTML.
  const drawer=el('dialog',undefined,'soc-drawer');drawer.id='socEvidence';drawer.setAttribute('aria-labelledby','socEvidenceTitle');document.body.append(drawer);
  const drawerTop=el('div',undefined,'soc-drawer-top');const drawerTitle=el('h2','Event evidence');drawerTitle.id='socEvidenceTitle';const close=button('Close ×',()=>drawer.close(),'soc-secondary');drawerTop.append(drawerTitle,close);drawer.append(drawerTop);
  const drawerBody=el('div',undefined,'soc-drawer-body');drawer.append(drawerBody);let selectedEvent=null,returnFocus=null;
  function inspectEvent(record,invoker){
   selectedEvent=M.safeEvent(record);returnFocus=invoker;drawerBody.replaceChildren();
   const description=el('p','Snapshot of a recorded observation. Stored risk is a classification, not a confirmed incident.','soc-note');drawerBody.append(description);
   const list=el('dl',undefined,'soc-evidence-fields');
   for(const [key,label] of [['timestamp','Recorded time (original)'],['src_ip','Recorded source IP'],['service','Service'],['eventid','Event type'],['username','Attempted username'],['risk','Stored risk'],['session_id','Session reference'],['source_event_id','Event reference'],['password','Credential value']]){list.append(el('dt',label),el('dd',selectedEvent[key]));}
   drawerBody.append(list,el('h3','Command / message'),el('pre',selectedEvent.command,'soc-command'));
   const links=el('div',undefined,'soc-drawer-actions');links.append(button('Filter this source',()=>{drawer.close();filterEvents('all',selectedEvent.src_ip)}),button('Open investigation',()=>{drawer.close();show('investigation')}));
   const source=selectedEvent.src_ip;
   if(selectedEvent.service==='ssh' && /^[a-f0-9]{12}$/i.test(selectedEvent.session_id) && window.HHSessionChat) {
    const scope={service:'ssh',kind:'session',reference:selectedEvent.session_id,source_ip:source==='—'||source==='-'?'':source};
    links.append(button('Investigate this SSH session',()=>{drawer.close();window.HHSessionChat.open(scope)}));
   }
   drawerBody.append(links);
   if(!drawer.open)drawer.showModal();close.focus();
  }
  drawer.addEventListener('keydown',e=>{
   if(e.key!=='Tab')return;
   const controls=[...drawer.querySelectorAll('button:not([disabled]),a[href],input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]')].filter(n=>n.tabIndex>=0&&n.getClientRects().length);
   const first=controls[0],last=controls[controls.length-1];
   if(!first){e.preventDefault();close.focus();return;}
   if(e.shiftKey&&(document.activeElement===first||!drawer.contains(document.activeElement))){e.preventDefault();last.focus();}
   else if(!e.shiftKey&&(document.activeElement===last||!drawer.contains(document.activeElement))){e.preventDefault();first.focus();}
  });
  drawer.addEventListener('close',()=>{if(document.querySelector('dialog[open]'))return;if(returnFocus?.isConnected&&returnFocus.getClientRects().length)returnFocus.focus();else if($('attackSearch').getClientRects().length)$('attackSearch').focus();else navButtons.get(active)?.focus();});
  function decorateRows(){for(const row of $('attackTable').rows){if(!row.hhEvidence||row.querySelector('.soc-inspect'))continue;const b=button('Inspect',()=>inspectEvent(row.hhEvidence,b),'soc-inspect');b.setAttribute('aria-label','Inspect '+row.hhEvidence.eventid+' from '+row.hhEvidence.src_ip);row.cells[0].append(b);row.cells[1].classList.add('soc-mono');row.cells[3].classList.add('soc-mono');row.cells[7].classList.add('soc-risk');}}
  new MutationObserver(decorateRows).observe($('attackTable'),{childList:true});decorateRows();
  // SERVICES: use existing investigation data; refreshing invokes the existing control.
  const services=views.get('services');
  let manualServiceRefresh=false;
  const serviceRefresh=button('Refresh evidence',()=>HHPanelRequests.preserveFocus(serviceRefresh,refreshServices),'soc-secondary');
  serviceRefresh.id='socRefreshServiceEvidence';
  sectionHeading(services,'Service evidence','Stored observations are not live service-health checks.',serviceRefresh);
  const serviceTabs=el('div',undefined,'soc-tabs');serviceTabs.setAttribute('role','tablist');serviceTabs.setAttribute('aria-label','Honeypot service');
  const serviceStatus=el('p',undefined,'soc-data-note');serviceStatus.id='socServiceStatus';serviceStatus.setAttribute('role','status');services.append(serviceStatus);
  const serviceContent=el('div');serviceContent.id='socServiceRefreshContent';serviceContent.append(serviceTabs);services.append(serviceContent);
  serviceRefresh.setAttribute('aria-controls',serviceContent.id);
  const serviceViews=new Map(),serviceButtons=new Map();
  const recordedServiceViews=new Map(),serviceMetricHosts=new Map();
  let shownServiceMetrics;
  const selectService=key=>{
   serviceViews.forEach((v,k)=>v.hidden=k!==key);
   serviceButtons.forEach((b,k)=>{b.setAttribute('aria-selected',String(k===key));b.tabIndex=k===key?0:-1});
  };
  ['ssh','web','database'].forEach((key,i)=>{const b=button(key==='ssh'?'SSH / Cowrie':key==='web'?'Web login':'Database',()=>selectService(key),'soc-tab');b.id='socServiceTab-'+key;b.setAttribute('role','tab');b.setAttribute('aria-controls','socService-'+key);serviceTabs.append(b);serviceButtons.set(key,b);const v=el('section');v.id='socService-'+key;v.setAttribute('role','tabpanel');v.setAttribute('aria-labelledby',b.id);serviceContent.append(v);serviceViews.set(key,v);b.addEventListener('keydown',e=>{if(!['ArrowRight','ArrowLeft','Home','End'].includes(e.key))return;e.preventDefault();const keys=[...serviceButtons.keys()];const next=e.key==='Home'?0:e.key==='End'?2:(i+(e.key==='ArrowRight'?1:2))%3;selectService(keys[next]);serviceButtons.get(keys[next]).focus();});});
  for(const [service,view] of serviceViews){
   const metrics=el('div');metrics.id=`socServiceMetrics-${service}`;
   view.append(metrics);serviceMetricHosts.set(service,metrics);
  }
  mount(original.sessions,serviceViews.get('ssh'),'SSH session details');selectService('ssh');
  for(const key of ['web','database']){
   const view=serviceViews.get(key),recorded=el('section'),contents=el('div');
   recorded.id=`socRecordedEvidence-${key}`;
   const heading=el('h3',key==='web'?'Web evidence':'Database evidence');
   heading.id=`socRecordedEvidenceHeading-${key}`;
   recorded.setAttribute('aria-labelledby',heading.id);
   recorded.append(heading,contents);view.append(recorded);
   recordedServiceViews.set(key,contents);
  }
  // INTELLIGENCE: keep the existing source table/lookup/map instance together.
  const intelligence=views.get('intelligence');sectionHeading(intelligence,'Threat intelligence & geolocation','Estimated locations for recorded sources and operator lookups.');mount(original.sources,intelligence,null);original.sources.querySelector(':scope > summary').hidden=true;
  const investigation=views.get('investigation');
  mount(original.ai,investigation,null);
  original.ai.querySelector(':scope > summary').hidden=true;
  original.verified.hidden=true;
  mount(original.alerts,investigation,'Saved AI assessments',true);
  // OPERATIONS: explicit limits, no fabricated host/collector/model status.
  const operations=views.get('operations');sectionHeading(operations,'Runtime visibility','Browser responses and actual service health are different signals.');
  const opsTable=el('div');opsTable.id='socOpsTable';operations.append(opsTable);
  mount(original.legacy,operations,'Additional AI report (legacy)',true);
  // Shared read-only render helpers.
  function time(value,compact=false){const date=new Date(value);if(Number.isNaN(date.getTime()))return M.scalar(value);return new Intl.DateTimeFormat('en-MY',{timeZone:'Asia/Kuala_Lumpur',...(compact?{hour:'2-digit',minute:'2-digit',second:'2-digit'}:{dateStyle:'medium',timeStyle:'medium'})}).format(date)+(compact?'':' MYT');}
  function table(parent,headers,rows){const wrap=el('div',undefined,'soc-scroll');wrap.tabIndex=0;wrap.setAttribute('role','region');wrap.setAttribute('aria-label','Scrollable evidence table');const t=el('table');const h=el('thead'),head=el('tr');headers.forEach(x=>head.append(el('th',x)));h.append(head);const body=el('tbody');if(!rows.length){const tr=el('tr'),td=el('td','No records returned.');td.colSpan=headers.length;tr.append(td);body.append(tr)}else rows.forEach(values=>{const tr=el('tr');values.forEach(v=>{const td=el('td');if(v instanceof Node)td.append(v);else td.textContent=M.scalar(v);tr.append(td)});body.append(tr)});t.append(h,body);wrap.append(t);parent.append(wrap);return wrap;}
  function renderEvents(){
   const snapshot=M.get('events');status.dataset.state=snapshot.status;
   status.textContent=snapshot.status==='error'?(snapshot.receivedAt?'Event API unavailable · Last successful data '+time(snapshot.receivedAt):'Event API unavailable'):snapshot.receivedAt?'Event API read '+time(snapshot.receivedAt,true)+' MYT':'Waiting for event API';
   const events=snapshot.data?.events||[];eventNotice.textContent=(snapshot.status==='error'?'Last request failed. Visible records may be stale. ':'')+events.length+' records returned by the event API. Time filtering and sorting happen locally; original timestamps are retained.';
   recentList.replaceChildren();if(!events.length){recentList.append(el('p',snapshot.status==='error'?'Events unavailable. Retry with Refresh events.':snapshot.status==='pending'?'Loading observations…':'No returned events.','soc-empty'));return;}
   M.orderEvents(events,'newest').slice(0,4).forEach(e=>{const b=button('',()=>inspectEvent(e,b),'soc-observation');const top=el('span',undefined,'soc-observation-top');top.append(el('span',e.service.toUpperCase(),'soc-service-badge'),el('time',time(e.timestamp,true)+' MYT'));b.append(top,el('strong',e.eventid),el('span',e.src_ip,'soc-mono'),el('span',e.risk+' classification','soc-risk-label risk-'+e.risk.toLowerCase()));recentList.append(b);});
  }
  function svg(tag,attrs={}){const n=document.createElementNS('http://www.w3.org/2000/svg',tag);Object.entries(attrs).forEach(([k,v])=>n.setAttribute(k,String(v)));return n;}
  function renderChart(){
   chart.replaceChildren();const snapshot=M.get('charts'),points=snapshot.data?.timeline||[];
   const sameRange=snapshot.data?.period===$('hhChartPeriod').value;
   if(snapshot.status==='error'){
    const stale=sameRange&&snapshot.receivedAt?' Last successful data: '+time(snapshot.receivedAt)+'.':'';
    const warning=el('p','Activity chart unavailable.'+stale,'soc-empty');warning.setAttribute('role','status');
    chart.append(warning,button('Retry chart',()=>window.HHRefreshChart?.(),'soc-secondary'));
    if(!sameRange)return;
   }
   if(!sameRange){chart.append(el('p','Loading activity for the selected range…','soc-empty'));return;}
   if(snapshot.status==='pending')chart.append(el('p','Refreshing activity for this range…','soc-note'));
   const good=points.filter(p=>M.number(p.count)!==null);if(!good.length){chart.append(el('p',snapshot.status==='pending'?'Loading activity…':'No recorded events in this chart period.','soc-empty'));return;}
   const width=Math.max(320,Math.round(chart.clientWidth||820)),height=260,pad=38,max=Math.max(1,...good.map(p=>p.count));const plot=svg('svg',{viewBox:`0 0 ${width} ${height}`,role:'img','aria-label':'Recorded event counts by returned time bucket; missing buckets are not inferred.'});
   const axis=svg('g',{'class':'soc-gridlines'});for(let i=0;i<4;i++){const y=24+i*56;axis.append(svg('line',{x1:pad,y1:y,x2:width-15,y2:y}));const txt=svg('text',{x:pad-8,y:y+4,'text-anchor':'end'});txt.textContent=String(Math.round(max*(1-i/3)));axis.append(txt)}plot.append(axis);
   const xy=good.map((p,i)=>[pad+(width-pad-20)*(good.length===1?.5:i/(good.length-1)),192-(p.count/max)*168]);
   const polygon=svg('polygon',{points:`${xy[0][0]},192 ${xy.map(p=>p.join(',')).join(' ')} ${xy.at(-1)[0]},192`,class:'soc-trend-fill'});plot.append(polygon,svg('polyline',{points:xy.map(p=>p.join(',')).join(' '),class:'soc-trend-line'}));
   good.forEach((p,i)=>{const hit=svg('circle',{cx:xy[i][0],cy:xy[i][1],r:5,class:'soc-trend-point',tabindex:0,'aria-label':p.label+': '+p.count+' events'});const title=svg('title');title.textContent=p.label+' · '+p.count+' events';hit.append(title);plot.append(hit)});
   const indexes=[...new Set(width<480?[0,Math.floor((good.length-1)/2),good.length-1]:[0,Math.floor((good.length-1)/3),Math.floor((good.length-1)*2/3),good.length-1])];indexes.forEach(i=>{const text=svg('text',{x:xy[i][0],y:220,'text-anchor':i===0?'start':i===good.length-1?'end':'middle',class:'soc-axis-label'});text.textContent=good[i].label;plot.append(text)});
   chart.append(plot,el('p','Returned buckets in API order · MYT · no inferred zero-activity intervals','soc-chart-footnote'));
  }
  function webSessionKey(session){
   const reference=session.session_id||session.reference_id;
   if(!reference)return '';
   return JSON.stringify([session.session_id?'session':'observation',reference,session.source_ip||null,session.evidence_origin]);
  }
  function webEvidenceFields(parent,values){
   const fields=el('dl',undefined,'hhdb-fields');
   for(const [label,value] of values){
    if(value!==null&&value!==undefined&&value!=='')fields.append(el('dt',label),el('dd',M.scalar(value)));
   }
   if(fields.children.length)parent.append(fields);
  }
  function renderWebSessions(box,details,expandedKeys){
   if(!Array.isArray(details.web_sessions)){
    box.append(el('p','Web session groups are unavailable. Use Refresh evidence.','soc-empty'));
    return;
   }
   const outcomes={decoy_login_accepted:'Decoy login accepted',simulated_acceptance:'Simulated login accepted',login_failed:'Login failed',
    no_login_outcome:'Login outcome unavailable'};
   const activities={'web.login.accepted':'Simulated login accepted','web.login.failed':'Login failed',
    'web.session.page':'Page visited','web.session.action':'Sample report previewed','web.session.closed':'Signed out'};
   const decoyActivities={'web.login.accepted':'Decoy login accepted','web.session.action':'Action recorded'};
   const actions={search_records:'Searched records',view_record:'Opened record',sign_out:'Signed out'};
   const panel=el('div',undefined,'hhdb-panel');
   const rows=el('div',undefined,'hhdb-rows');
   rows.id='socWebSessions';
   const sessions=details.web_sessions;
   if(details.total_web_sessions>sessions.length){
    panel.append(el('p',`Showing ${sessions.length} of ${details.total_web_sessions} Web evidence groups.`,'soc-note'));
   }
   for(const session of sessions){
    const group=el('details');
    const key=webSessionKey(session);
    if(key){group.dataset.webSessionKey=key;group.open=expandedKeys.has(key);}
    const reference=session.session_id||session.reference_id||'Uncorrelated observation';
    const outcome=Object.hasOwn(outcomes,session.outcome)?outcomes[session.outcome]:'Login outcome unavailable';
    const demo=session.evidence_origin==='local_demo_preview';
    const functional=session.evidence_origin==='functional_decoy';
    group.append(el('summary',[reference,session.source_ip||'Source unavailable',demo?'Local demo preview':functional?'Active decoy':null,outcome,
     `${session.event_count} ${session.event_count===1?'event':'events'}`,session.last_seen?time(session.last_seen):null].filter(Boolean).join(' · ')));
    webEvidenceFields(group,[['Session reference',session.session_id],['First observed',session.first_seen?time(session.first_seen):null]]);
    if(session.timeline_truncated){
     group.append(el('p',`Showing the first ${session.events.length} of ${session.event_count} events.`,'soc-note'));
    }
    const timeline=el('ol',undefined,'hhdb-timeline');
    for(const event of session.events){
     const item=el('li');
     const label=functional&&Object.hasOwn(decoyActivities,event.event_type)?decoyActivities[event.event_type]:
      event.event_type==='web.login.failed'&&demo?'Simulated login failed':
      Object.hasOwn(activities,event.event_type)?activities[event.event_type]:M.scalar(event.event_type);
     item.append(el('strong',label),el('p',event.timestamp?time(event.timestamp):'Time unavailable'));
     webEvidenceFields(item,[['Event reference',event.attempt_id],['Event type',event.event_type],
      ['Username',event.username],['Page',event.route],['Action',Object.hasOwn(actions,event.action)?actions[event.action]:event.action],
      ['Record',event.record_id],
      ['Stored risk',event.risk_level]]);
     timeline.append(item);
    }
    group.append(el('h4','Observed timeline'),timeline);
    rows.append(group);
   }
   if(!sessions.length)rows.append(el('p','No Web observations recorded.','soc-empty'));
   panel.append(rows);box.append(panel);
  }
  async function refreshServices(){
   if(manualServiceRefresh)return;
   manualServiceRefresh=true;
   serviceRefresh.disabled=true;
   HHPanelRequests.announce(serviceStatus,'Refreshing service evidence…');
   try {
    await window.HHRefreshExplorer();
   } finally {
    manualServiceRefresh=false;
    renderServices();
   }
  }
  function renderServices(){
   const snap=M.get('services'),v=snap.data?.investigation,details=snap.data?.details;
   const pending=snap.status==='pending';
   serviceRefresh.disabled=pending||manualServiceRefresh;
   const failed=Object.entries(snap.data?.requests||{}).filter(([,state])=>state.error);
   const scopes={investigation:'investigation evidence',details:'Web and Database service details'};
   const count=v?.verified.total_events;
   const message=manualServiceRefresh?'Refreshing service evidence…':pending&&!failed.length?'Refreshing stored service evidence…':failed.length?
    failed.map(([key,state])=>HHPanelRequests.describe({...state,status:'error'},{noun:scopes[key]})).join(' '):
    snap.receivedAt?HHPanelRequests.describe(snap,{noun:'service evidence',
     count:Number.isSafeInteger(count)?`${count} stored events${Number.isSafeInteger(details?.total_web_sessions) ? ` and ${details.total_web_sessions} Web evidence groups` : ''}`:undefined}):'Loading stored evidence…';
   HHPanelRequests.announce(serviceStatus,message);
   serviceContent.setAttribute('aria-busy',String(pending));
   if(v?.service_metrics&&v.service_metrics!==shownServiceMetrics&&window.HHEvidenceMetrics){
    for(const [key,host] of serviceMetricHosts){
     host.replaceChildren();window.HHEvidenceMetrics.render(host,key,v.service_metrics);
    }
    shownServiceMetrics=v.service_metrics;
   }
   for(const key of ['web','database']){const box=recordedServiceViews.get(key);if(key==='database'&&window.HHDatabaseSessions){window.HHDatabaseSessions.mount(box);continue;}if(pending&&box.childElementCount)continue;
    const expandedKeys=key==='web'?new Set(Array.from(box.querySelectorAll('#socWebSessions > details[open][data-web-session-key]'),group=>group.dataset.webSessionKey)):null;
    box.replaceChildren();if(!details){box.append(el('p','Detailed evidence unavailable. Use Refresh evidence.','soc-empty'));continue;}
    if(key==='web'){
     renderWebSessions(box,details,expandedKeys);
    }else{table(box,['Connection / details','First observed (MYT)','Source','Events','Connections','Handshakes','Stored risk'],(details.database_sessions||[]).map(s=>{const detail=el('details');detail.append(el('summary',s.session_id||'No ID'),el('p','Last observed: '+time(s.last_seen)),el('p','Event types: '+(s.event_types||[]).join(', ')));return[detail,time(s.first_seen),s.source_ip,s.events,s.connections,s.handshake_responses,s.risk_level]}));}
   }
  }
  function renderSourcesBrief(){sourceList.replaceChildren();const rows=$('hhSourceRows');const list=[...rows.rows].filter(r=>r.cells.length>=8);if(!list.length){sourceList.append(el('p','No source rows available.','soc-note'));return;}list.slice(0,3).forEach(r=>{const line=el('div',undefined,'soc-source-line');line.append(el('span',r.cells[0].textContent,'soc-mono'),el('span',r.cells[1].textContent),el('strong',r.cells[2].textContent+' events'));sourceList.append(line);});sourceList.append(el('p',list.length+' displayed recorded addresses · not a count of people','soc-note'));}
  function renderOps(){opsTable.replaceChildren();table(opsTable,['Browser observation','Last result','Last successful read (MYT)','Scope'],[['events','Event API'],['charts','Chart API'],['services','Investigation evidence']].map(([key,label])=>{const s=M.get(key);return[label,s.status==='ready'?'Response received':s.status==='error'?'Request failed':'Not received',s.receivedAt?time(s.receivedAt):'—',s.status==='error'?s.error:'Not a container-health check']}));}
  const rerender=e=>{if(e.detail?.kind==='events')renderEvents();if(e.detail?.kind==='charts')renderChart();if(e.detail?.kind==='services')renderServices();renderOps();};document.addEventListener('honeyhive:soc-data',rerender);
  new MutationObserver(renderSourcesBrief).observe($('hhSourceRows'),{childList:true});
  window.HHGraphs?.mount({overview,chartArea,recentArea,serviceViews,intelligence,show,selectService,time});
  renderEvents();renderChart();renderServices();renderSourcesBrief();renderOps();
  window.addEventListener('resize',()=>{if(active==='overview')renderChart();});
  const recentLoaded=store.get('honeyhive.soc.workspace.v1');show(views.has(recentLoaded)?recentLoaded:'overview');
  shell.dataset.ready='true';
  const footer=el('footer','HoneyHive · observed evidence, explicit uncertainty · all existing collectors and API schedules retained','soc-footer');main.append(footer);
  document.querySelectorAll('.hh-table-scroll,.hat-table-wrap').forEach(w=>{w.tabIndex=0;w.setAttribute('role','region');w.setAttribute('aria-label','Scrollable evidence table')});
 }
 const ready=()=>requestAnimationFrame(init);
 if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',ready,{once:true});else ready();
})();
