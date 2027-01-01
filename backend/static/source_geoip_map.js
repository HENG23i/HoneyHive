/* HoneyHive estimated source-IP map v1.0.0. Display only; no event writes. */
(() => {
  'use strict';
  function init() {
    const host = document.getElementById('hhSources');
    if (!host || document.getElementById('hhGeoMapSection')) return;
    const make = (tag, text) => {
      const element = document.createElement(tag);
      if (text !== undefined) element.textContent = String(text);
      return element;
    };
    const finite = v => typeof v === 'number' && Number.isFinite(v);
    const words = v => typeof v === 'string' && v.trim() ? v : 'Not provided';
    const coordinate = r => r && r.status === 'located' && finite(r.latitude) &&
      finite(r.longitude) && Math.abs(r.latitude) <= 85.05112878 && Math.abs(r.longitude) <= 180;
    const statuses = {
      non_public: 'Non-public address: no geographic marker.',
      not_found: 'No location record in the local database.',
      invalid_ip: 'Invalid IP address: no marker.',
      unavailable: 'Lookup unavailable: no marker.',
      database_unavailable: 'Local GeoIP database unavailable.',
      database_error: 'Local GeoIP database could not be read.',
      dependency_unavailable: 'Local GeoIP dependency unavailable.'
    };
    const section = make('section');
    section.id = 'hhGeoMapSection';
    const heading = make('h3', 'Estimated IP Locations');
    const description = make('p', 'The map shows approximate network areas. Device location and identity require independent evidence.');
    const toolbar = make('div'); toolbar.className = 'hhgm-toolbar';
    const button = (text, id) => { const b = make('button', text); b.type='button'; b.id=id; return b; };
    const layers = make('fieldset'); layers.className = 'hhgm-layers';
    layers.append(make('legend', 'Map layer'));
    function layerOption(text, id, value) {
      const label = make('label');
      const input = make('input'); input.type = 'radio'; input.name = 'hhGeoMapLayer'; input.id = id; input.value = value;
      label.append(input, make('span', text)); layers.append(label);
      return input;
    }
    const recordedButton = layerOption('Recorded Sources', 'hhGeoMapRecorded', 'recorded');
    const testButton = layerOption('IP lookup location', 'hhGeoMapTest', 'test');
    const fitButton = button('Fit visible locations', 'hhGeoMapFit');
    const clearButton = button('Clear lookup', 'hhGeoMapClear');
    toolbar.append(fitButton, clearButton);
    const status = make('p'); status.id = 'hhGeoMapStatus'; status.setAttribute('role','status');
    status.setAttribute('aria-live', 'polite'); status.setAttribute('aria-atomic', 'true');
    const legend = make('p', 'Blue = recorded source estimate · Orange = manual lookup · Shading = provider accuracy radius, when available.');
    legend.className='hhgm-caption';
    const viewport = make('div'); viewport.id='hhGeoMapCanvas'; viewport.setAttribute('aria-label','Estimated source-IP location map');
    const tileStatus = make('p', 'Online background loads when the map becomes visible.'); tileStatus.id='hhGeoMapTileStatus';
    const privacy = make('p', 'GeoIP lookups remain local. Online map images contact the tile provider, which sees your browser’s network address and requested map area. Raw source IPs and location details are not included in tile requests.');
    privacy.className='hhgm-caption';
    const picker=make('label','Location details');
    picker.id='hhGeoPicker';
    const select=make('select');
    select.setAttribute('aria-controls','hhGeoSelection');
    picker.append(select);
    const card=make('section');
    card.id='hhGeoSelection'; card.hidden=true;
    card.setAttribute('aria-label','Selected IP location');
    const close=button('Close','hhGeoClose');
    const content=make('div');
    content.setAttribute('aria-live','polite');
    card.append(close,content);
    section.append(heading, description, layers, toolbar, status, legend, viewport, picker, card, tileStatus, privacy);
    host.append(section);

    let mode='recorded', map=null, layer=null, tiles=null, renderQueued=false;
    let lastKey='', lastTest=null, focusRequested=false, nearViewport=false, tileTimer=null, fitMessage='';
    let tileFailed=false, tileLoaded=false;
    const state = () => window.HoneyHiveGeoIPMapState || {sources:[],results:new Map(),test:null};
    function updateModes() {
      recordedButton.checked = mode === 'recorded';
      testButton.checked = mode === 'test';
      section.dataset.mode=mode;
      clearButton.disabled=!state().test || typeof state().clearTest!=='function';
    }
    function features() {
      const s=state();
      if (mode==='test') {
        const test=s.test?.phase==='result' ? s.test : s.test?.previous;
        return coordinate(test?.result)
          ? [{kind:'test',ip:test.result.ip || test.ip,events:null,result:test.result}] : [];
      }
      return s.sources.filter(x => x.public_ip === true && coordinate(s.results.get(x.ip)))
        .map(x => ({...x,kind:'recorded',result:s.results.get(x.ip)}));
    }
    function updateStatus(points) {
      fitButton.disabled=!map || points.length===0;
      if (fitMessage) return;
      const s=state();
      if (mode==='recorded') {
        const waiting=s.sources.filter(x => x.lookup_eligible && !s.results.has(x.ip)).length;
        const stale=s.staleResults?.size || 0;
        status.textContent=points.length + ' mappable recorded IP(s) / ' + s.sources.length +
          ' displayed source(s). ' + (points.length ? 'Locations describe recorded addresses; original-client identity is not verified.' : 'No mappable recorded-source locations available.') +
          (waiting ? ' ' + waiting + ' lookup(s) pending.' : '') +
          (stale ? ' Using last successful data for ' + stale + ' lookup(s).' : '') + ' Up to 100 sources are looked up.';
      } else {
        const t=s.test;
        if (!t) status.textContent='Use the IP address lookup above to show an estimate.';
        else if(t.phase==='pending') status.textContent='Looking up ' + t.ip + '.' +
          (points.length ? ' Showing the previous lookup location while loading.' : '');
        else if(t.phase==='error' && points.length) status.textContent='Lookup failed for ' + t.ip +
          '. Last successful data: ' + t.previous.ip + ' · ' + t.previous.receivedAt.toISOString() + '.';
        else if(points.length) status.textContent='Manual lookup for ' + t.ip + '. This estimate is separate from recorded events.';
        else {
          const r=t.result || {};
          status.textContent='Manual lookup for ' + t.ip + '. ' + (statuses[r.status] ||
            (r.status==='located' ? 'Valid coordinates within this map’s projection were not supplied; no marker.' : 'No map location available.'));
        }
      }
    }
    let chosen=null, available=[], markers=[];
    function choose(f, reveal=false) {
      const expanded=content.querySelector('details')?.open && chosen?.ip===f?.ip && chosen?.kind===f?.kind;
      chosen=f || null;
      select.value=f ? String(available.indexOf(f)) : '';
      markers.forEach(({marker,feature})=>{
        const active=feature===chosen;
        marker.setRadius(active?11:feature.kind==='test'?9:7);
        marker.setStyle({weight:active?4:2,color:active?'#101827':feature.kind==='test'?'#b45309':'#1d4ed8'});
      });
      card.hidden=!f;content.replaceChildren();
      if(!f)return;
      const r=f.result, manual=f.kind==='test';
      const location=[r.city,r.region,r.country].filter(v=>typeof v==='string' && v.trim());
      const badge=make('span',manual?'Manual lookup':'Recorded source');
      badge.className='hhgm-kind';
      const title=make('h4',[...new Set(location)].join(', ') || 'Estimated network area');
      const fields=make('dl'),extra=make('details'),metadata=make('dl');
      const add=(parent,name,value)=>{
        const group=make('div');group.append(make('dt',name),make('dd',value));parent.append(group);
      };
      add(fields,'IP address',f.ip);
      if(!manual)add(fields,'Recorded events',Number.isSafeInteger(f.events)?f.events.toLocaleString():'Unavailable');
      add(fields,'Accuracy radius',finite(r.accuracy_radius_km)&&r.accuracy_radius_km>=0?r.accuracy_radius_km+' km':'Unavailable');
      add(metadata,'Estimated coordinates',r.latitude+', '+r.longitude);
      add(metadata,'Provider',words(r.provider));
      add(metadata,'Database build (UTC)',words(r.database_build_utc));
      extra.append(make('summary','More details'),metadata);extra.open=!!expanded;
      content.append(badge,title,fields,make('p','GeoIP estimates the network area. It cannot identify a person or pinpoint a device.'),extra);
      if(reveal){close.focus({preventScroll:true});card.scrollIntoView({block:'nearest'})}
    }
    close.onclick=()=>{choose(null);select.focus()};
    select.onchange=()=>choose(select.value===''?null:available[Number(select.value)]);
    card.addEventListener('keydown',e=>{if(e.key==='Escape'){e.preventDefault();close.click()}});
    let previousMode='';
    function updateSelection(points){
      const manual=mode==='test' && (mode!==previousMode || available[0]?.ip!==points[0]?.ip);
      const next=manual?points[0]:points.find(f=>f.kind===chosen?.kind && f.ip===chosen?.ip);
      previousMode=mode;available=points;picker.hidden=!points.length;
      select.replaceChildren(new Option('Select an address or a map marker',''));
      points.forEach((f,i)=>select.add(new Option(f.ip,String(i))));
      choose(next);
    }
    function fit(points) {
      if(!map || !points.length) return false;
      // Circles must already be on a map before Leaflet can calculate bounds.
      const bounds=layer.getBounds();
      if(!bounds.isValid()) return false;
      map.fitBounds(bounds,{padding:[30,30],maxZoom:10,animate:false});
      return true;
    }
    function draw(points, key) {
      if(!map) return;
      if(key!==lastKey) {
        layer.clearLayers();markers=[];
        points.forEach(f=> {
          const r=f.result, pos=[r.latitude,r.longitude];
          const color=f.kind==='test' ? '#b45309' : '#1d4ed8';
          if(finite(r.accuracy_radius_km) && r.accuracy_radius_km>0 && r.accuracy_radius_km<=20000) {
            window.L.circle(pos,{radius:r.accuracy_radius_km*1000,color,weight:1,
              fillColor:color,fillOpacity:0.12,interactive:false,className:'hhgm-accuracy-area'}).addTo(layer);
          }
          const marker=window.L.circleMarker(pos,{radius:f.kind==='test'?9:7,color,weight:2,
            fillColor:color,fillOpacity:0.85,className:'hhgm-marker hhgm-'+f.kind});
          markers.push({marker,feature:f});
          marker.on('click',()=>choose(available.find(x=>x.kind===f.kind && x.ip===f.ip),true));
          marker.addTo(layer);
        });
        updateSelection(points);lastKey=key;
      }
      section.dataset.markerCount=String(points.length);
      if(focusRequested) {if(points.length)fit(points);else map.setView([15,0],2);focusRequested=false;}
    }
    let selectionKey='';
    function render() {
      renderQueued=false;
      const s=state();
      if(s.test!==lastTest) {
        if(s.test) {mode='test';focusRequested=s.test.phase==='result';}
        lastTest=s.test;
      }
      updateModes();
      const points=features(), key=JSON.stringify([mode,points]);
      if (key!==lastKey) fitMessage='';
      if(!map && selectionKey!==key){updateSelection(points);selectionKey=key}
      draw(points,key);
      updateStatus(points);
    }
    function schedule() {if(!renderQueued){renderQueued=true;requestAnimationFrame(render);}}
    function visible() {
      const rect=viewport.getBoundingClientRect();
      return !document.hidden && rect.width>0 && rect.height>0 && rect.bottom>0 && rect.top<innerHeight;
    }
    function ensureMap() {
      if(!nearViewport || !visible()) return;
      if(map) {map.invalidateSize({pan:false});schedule();return;}
      if(!window.L || typeof window.L.map!=='function') {
        tileStatus.textContent='Local Leaflet library unavailable. Source table and text lookup still work.';return;
      }
      try {
        const cfg=window.HoneyHiveMapConfig || {};
        const url=cfg.tileUrl || 'https://tile.openstreetmap.org/{z}/{x}/{y}.png';
        if(!url.startsWith('https://')) throw new Error('Use an HTTPS tile URL.');
        map=window.L.map(viewport,{scrollWheelZoom:false,minZoom:2,maxZoom:12,worldCopyJump:false});
        map.setView([15,0],2);
        layer=window.L.featureGroup().addTo(map);
        tiles=window.L.tileLayer(url,{
          attribution:cfg.attribution || '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors',
          maxZoom:12,minZoom:2,noWrap:true,updateWhenIdle:true,updateWhenZooming:false,keepBuffer:1,
          referrerPolicy:'strict-origin-when-cross-origin'
        });
        tiles.on('loading',()=>{
          tileFailed=false;tileLoaded=false;
          tileStatus.textContent='Loading online background…';
          clearTimeout(tileTimer);
          tileTimer=setTimeout(()=>{
            if(!tileLoaded) tileStatus.textContent='Online background has not loaded. Check internet access; local evidence is still available.';
          },12000);
        });
        tiles.on('tileerror',()=>{tileFailed=true;tileStatus.textContent='Some map images are unavailable. Check internet access or tile-provider availability; local lookups still work.';});
        tiles.on('tileload',()=>{tileLoaded=true;});
        tiles.on('load',()=>{
          clearTimeout(tileTimer);
          if(!tileFailed) tileStatus.textContent='Online background: OpenStreetMap. GeoIP lookup: local MaxMind database.';
        });
        tiles.addTo(map);schedule();
      } catch(error) {
        tileStatus.textContent='Map could not initialize: '+error.message+'. Text lookup remains available.';
      }
    }
    layers.addEventListener('change', event => {
      if (!event.target.checked) return;
      mode = event.target.value; focusRequested = true; fitMessage = ''; render();
    });
    fitButton.addEventListener('click', () => {
      const points = features();
      draw(points, JSON.stringify([mode, points]));
      if (fit(points)) {
        fitMessage = mode === 'test' ? 'Map fitted to the IP lookup location.'
          : `Map fitted to ${points.length} recorded ${points.length === 1 ? 'location' : 'locations'}.`;
      } else {
        fitMessage = points.length ? 'Map fit unavailable.' : 'No visible locations to fit.';
      }
      status.textContent = fitMessage;
    });
    clearButton.addEventListener('click',()=>{
      state().clearTest();
      mode='recorded';lastTest=null;focusRequested=true;
      fitMessage='';render();
    });
    document.addEventListener('honeyhive:geoip-map-update',schedule);
    if('IntersectionObserver' in window) new IntersectionObserver(entries=>{
      nearViewport=entries.some(e=>e.isIntersecting);if(nearViewport)ensureMap();
    }).observe(viewport);
    else {nearViewport=true;window.addEventListener('scroll',ensureMap,{passive:true});}
    if('ResizeObserver' in window) new ResizeObserver(()=>{if(nearViewport)ensureMap();}).observe(viewport);
    document.addEventListener('visibilitychange',ensureMap);
    document.addEventListener('toggle',()=>requestAnimationFrame(ensureMap),true);
    window.addEventListener('resize',ensureMap);
    render();ensureMap();
  }
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init);
  else init();
})();
