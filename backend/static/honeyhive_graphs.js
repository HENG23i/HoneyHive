(() => {
'use strict';
const $=id=>document.getElementById(id), services=['ssh','web','database'],names=['SSH','Web','Database'],colors=['#70b6ff','#bd9aff','#4ed9ba','#ff8789','#ffc266','#77dba6','#a2b3c6'];
function node(tag,text,cls){const n=document.createElement(tag);if(text!=null)n.textContent=text;if(cls)n.className=cls;return n}
function btn(label,fn){const n=node('button',label);n.type='button';n.onclick=fn;return n}
function box(title,sub){const n=node('section',null,'hvBox');n.append(node('h3',title));if(sub)n.append(node('p',sub));return n}
function key(label,i){const n=node('span',label,'hvKey');n.style.setProperty('--ink',colors[i]);return n}
function meter(label,v,max,i){const n=node('div',null,'hvMeter'),bar=node('div'),fill=node('i');bar.append(fill);fill.style.width=100*v/Math.max(1,max)+'%';fill.style.background=colors[i];n.append(node('span',label),node('b',v.toLocaleString()),bar);return n}
function ring(title,labels,values,total,offset,open){
 const n=box(title),wrap=node('div',null,'hvSplit'),ring=node('div',null,'hvRing'),center=node('div'),list=node('div',null,'hvList');
 if(!total){n.append(node('p','No events in this period.'));return n}
 const rest=total-values.reduce((x,y)=>x+y,0);
 if(rest>0){labels.push('Other');values.push(rest)}
 let pos=0;const stops=[];
 values.forEach((v,i)=>{const start=pos;pos+=100*v/total;const j=i===3?6:i+offset;
 stops.push(colors[j]+' '+start+'% '+pos+'%');
 const row=open&&i<3?btn('',()=>open(i)):node('div');row.className='hvPair';row.append(key(labels[i],j),node('strong',v.toLocaleString()+' · '+(100*v/total).toFixed(1)+'%'));list.append(row)});
 center.append(node('strong',total.toLocaleString()),node('span','Events'));ring.append(center);ring.style.background='conic-gradient('+stops.join(',')+')';wrap.append(ring,list);n.append(wrap);return n
}
function trend(data){
 const n=box('Event activity','Recorded intervals in Malaysia time'),legend=node('div',null,'hvLegend'),plot=node('div',null,'hvPlot'),read=node('p','Select a point for exact counts.'),details=node('details');
 names.forEach((s,i)=>legend.append(key(s,i)));details.append(node('summary','Counts by interval'));
 const rows=data.series,describe=r=>r.label+' · '+names.map((s,i)=>s+' '+r[services[i]]).join(' · ');
 if(!rows.length){n.append(node('p','No events in this period.'));return n}
 rows.forEach(r=>details.append(node('p',describe(r))));n.append(legend,plot,read,details);
 function paint(){
 const w=Math.max(280,plot.clientWidth),h=244,step=Math.max(1,Math.ceil(rows.reduce((m,r)=>Math.max(m,r.ssh,r.web,r.database),0)/4)),left=22+String(step*4).length*10;
 const svg=(tag,attrs)=>{const s=document.createElementNS('http://www.w3.org/2000/svg',tag);for(const k in attrs)s.setAttribute(k,attrs[k]);return s};
 const graph=svg('svg',{viewBox:'0 0 '+w+' '+h,role:'group','aria-label':'Events per recorded interval'}),x=i=>rows.length===1?w/2:left+i*(w-left-18)/(rows.length-1),y=v=>194-42*v/step;
 function label(t,a,b,anchor){const l=svg('text',{x:a,y:b,'text-anchor':anchor,fill:'#c4d1df'});l.textContent=t;graph.append(l)}
 for(let i=0;i<=4;i++){graph.append(svg('line',{x1:left,x2:w-15,y1:y(i*step),y2:y(i*step),stroke:'#354453','stroke-dasharray':'4 4'}));label(i*step,left-8,y(i*step)+5,'end')}
 services.forEach((s,j)=>{graph.append(svg('polyline',{points:rows.map((r,i)=>x(i)+','+y(r[s])).join(' '),fill:'none',stroke:colors[j],'stroke-width':3,'stroke-linejoin':'round'}));
 rows.forEach((r,i)=>{const pt=svg('circle',{cx:x(i),cy:y(r[s]),r:5,fill:colors[j],tabindex:j===0?0:-1,'aria-label':describe(r)});for(const e of ['mouseenter','focus','click'])pt.addEventListener(e,()=>read.textContent=describe(r));graph.append(pt)})});
 const ticks=Math.min(rows.length,Math.max(2,Math.floor(w/135)));
 for(let i=0;i<ticks;i++){const k=ticks===1?0:Math.round(i*(rows.length-1)/(ticks-1));label(rows[k].label,x(k),228,ticks===1?'middle':i===0?'start':i===ticks-1?'end':'middle')}
 plot.replaceChildren(graph)}
 let last=0;const observer=new ResizeObserver(()=>{if(plot.clientWidth&&last!==plot.clientWidth){last=plot.clientWidth;paint()}});observer.observe(plot);n.dispose=()=>observer.disconnect();return n
}
function heat(d){
 const n=box('Activity by weekday','Two-hour intervals · MYT · Brighter cells contain more events'),scroll=node('div',null,'hvScroll'),grid=node('div',null,'hvHeat'),m=Math.max(1,...d.heatmap.flat());scroll.tabIndex=0;grid.append(node('span'));
 for(let i=0;i<24;i+=2)grid.append(node('span',String(i).padStart(2,'0')));
 d.heatmap.forEach((row,i)=>{grid.append(node('span',['Mon','Tue','Wed','Thu','Fri','Sat','Sun'][i]));row.forEach(v=>{const cell=node('span',v||'–');cell.style.background='rgba(59,210,178,'+(.04+.91*v/m)+')';cell.style.color=v/m>.37?'#04141a':'white';grid.append(cell)})});scroll.append(grid);n.append(scroll);return n
}
function sources(d){const n=box('Most active sources','Up to five recorded addresses');for(const s of d.sources)n.append(meter(s.source_ip,s.count,d.sources[0].count,0));if(!d.sources.length)n.append(node('p','No recorded addresses.'));return n}
function auth(d,which=services){const n=box('Authentication outcomes','Recorded login decisions'),max=Math.max(1,...which.flatMap(s=>Object.values(d.auth[s])));for(const s of which){n.append(node('h4',names[services.indexOf(s)]),meter('Accepted',d.auth[s].accepted,max,5),meter('Rejected',d.auth[s].rejected,max,3))}return n}
function mount({overview,chartArea,recentArea,serviceViews,intelligence,show,selectService,time}){
 const root=node('div',null,'hvGrid'),legacy=$('hhCharts').querySelector('.hh-chart-grid'),dialog=node('dialog',null,'hvDialog'),extras=new Map();
 $('hhCharts').append(root);document.body.append(dialog);dialog.setAttribute('aria-label','Session evidence');
 const originalGrid=overview.querySelector('.soc-overview-grid');originalGrid.after(recentArea);originalGrid.classList.add('hvMain');recentArea.classList.add('hvRecent');
 function extra(host,title){const fold=node('details',null,'hvExtra');fold.append(node('summary',title));const body=node('div',null,'hvGrid');fold.append(body);host.append(fold);return body}
 for(const [s,v] of serviceViews){const b=extra(v,'Activity charts');v.firstElementChild.after(b.parentElement);extras.set(s,b)}
 const intel=extra(intelligence,'Source and timing charts');intelligence.firstElementChild.after(intel.parentElement);
 function inspect(s){
 const close=btn('Close',()=>dialog.close());dialog.replaceChildren(close,node('h2',names[services.indexOf(s.service)]+' evidence'),node('p',s.session_id||'Individual observation'),node('p',(s.source_ip||'Source unavailable')+' · '+s.origin),node('p',time(s.first_seen)+' — '+time(s.last_seen)),node('h3',s.event_count+' recorded events in range'));
 const list=node('ol');for(const e of s.events){const li=node('li');li.append(node('strong',e.event_type),node('p',time(e.timestamp)));if(e.detail)li.append(node('p',e.detail));li.append(node('code',e.source_event_id||'Reference unavailable'));list.append(li)}
 dialog.append(list);if(s.truncated)dialog.append(node('p','Only selected records are shown.'));dialog.append(btn('Browse service evidence',()=>{dialog.close();show('services');selectService(s.service);$('socServiceTab-'+s.service).focus()}));dialog.showModal();close.focus()
 }
 let selected='all',previous='',graph;
 function timeline(d,fixed){
 const n=box('Session activity','First to last observation in range · A dot marks one recorded time. Select a row for evidence.'),scroll=node('div',null,'hvScroll'),list=node('div',null,'hvLanes');
 scroll.tabIndex=0;scroll.append(list);n.classList.add('hvWide');
 function draw(){
 const a=d.sessions.filter(s=>fixed?s.service===fixed:selected==='all'||s.service===selected).slice(0,6);list.replaceChildren();
 if(!a.length){list.append(node('p','No matching sessions or observations.'));return}
 const lo=Math.min(...a.map(s=>Date.parse(s.first_seen))),hi=Math.max(...a.map(s=>Date.parse(s.last_seen))),span=Math.max(1,hi-lo);
 list.append(node('p','Latest '+a.length+' groups · '+time(lo)+' — '+time(hi)));
 const axis=node('div',null,'hvLane'),ticks=node('span',null,'hvTicks');
 const clock=new Intl.DateTimeFormat('en-GB',{timeZone:'Asia/Kuala_Lumpur',...(span>=86400000?{month:'short',day:'numeric'}:{hour:'2-digit',minute:'2-digit',second:'2-digit'})});
 for(const f of (hi===lo?[0]:[0,.5,1]))ticks.append(node('span',clock.format(lo+span*f)));
 axis.append(node('span','Service / Reference'),ticks,node('span','Events'));list.append(axis);
 for(const s of a){const i=services.indexOf(s.service),b=btn('',()=>inspect(s)),track=node('span',null,'hvTrack'),bar=node('i'),start=Date.parse(s.first_seen),end=Date.parse(s.last_seen);
 b.className='hvLane';b.title=time(start)+' — '+time(end);bar.style.background=colors[i];bar.style.left=100*(start-lo)/span+'%';bar.style.width=100*(end-start)/span+'%';if(start===end)bar.className='hvPoint';
 track.append(bar);b.append(key(names[i]+' · '+(s.session_id?.slice(-8)||'Single event'),i),track,node('span',s.event_count+' ›'));list.append(b)}
 }
 if(!fixed){const select=node('select');select.setAttribute('aria-label','Session service');['all',...services].forEach((s,i)=>select.add(new Option(i?names[i-1]:'All services',s)));select.value=selected;select.onchange=()=>{selected=select.value;draw()};n.append(select)}
 n.append(scroll);draw();return n
 }

 function render(){
 const snap=HHSOC.get('charts'),d=snap.data?.period===$('hhChartPeriod').value?snap.data.visual:null;
 const range=$('hhChartPeriod').selectedOptions[0].textContent;
 const notice=range+' · '+(snap.status==='error'?'Refresh failed. ':'')+(d?'Last read '+time(snap.receivedAt):'Charts unavailable or loading.');
 for(const b of [...extras.values(),intel])b.parentElement.firstChild.textContent='Activity charts · '+notice;
 const signature=JSON.stringify(d);if(signature===previous)return;
 previous=signature;graph?.dispose();root.replaceChildren();for(const b of [...extras.values(),intel])b.replaceChildren();
 legacy.hidden=!!d;legacy.classList.toggle('hvHidden',!!d);
 if(!d)return;
 const note=[d.demo_event_count?d.demo_event_count+' preview events included':'',d.invalid_timestamp_count?d.invalid_timestamp_count+' records with invalid timestamps omitted':''].filter(Boolean).join(' · ');
 if(note)root.append(node('p',note,'hvWide'));
 graph=trend(d);
 root.append(graph,ring('Events by service',[...names],services.map(s=>d.service_counts[s]),d.total_events,0,i=>{show('services');selectService(services[i]);$('socServiceTab-'+services[i]).focus()}),timeline(d),auth(d),ring('Risk distribution',['High','Medium','Low'],['High','Medium','Low'].map(k=>d.risk_counts[k]),d.total_events,3),heat(d),sources(d));
 intel.append(heat(d),sources(d));
 for(const [s,b] of extras)b.append(auth(d,[s]),timeline(d,s))
 }
 document.addEventListener('honeyhive:soc-data',e=>{if(e.detail?.kind==='charts')render()});render()
}
window.HHGraphs={mount};
})();
