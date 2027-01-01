/* HoneyHive GeoIP UI v1.0.0 — additive, local lookup only; no event writes. */
(() => {
  "use strict";

  function init() {
    const root = document.getElementById("hhSources");
    const rows = document.getElementById("hhSourceRows");
    if (!root || !rows || document.getElementById("hhGeoIpTools")) return;

    // Structured map bridge; results are still obtained by this existing UI.
    const mapState = {version: 1, sources: [], results: new Map(), staleResults: new Map(), test: null};
    window.HoneyHiveGeoIPMapState = mapState;
    const notifyMap = () => document.dispatchEvent(new Event("honeyhive:geoip-map-update"));

    const node = (tag, text) => {
      const item = document.createElement(tag);
      if (text !== undefined) item.textContent = String(text);
      return item;
    };
    const label = value => typeof value === "string" && value.trim()
      ? value.trim() : "Not provided";
    const validNumber = value => typeof value === "number" && Number.isFinite(value);
    const states = {
      located: "Estimated location available",
      non_public: "Non-public — not geolocatable",
      not_found: "No database match",
      invalid_ip: "Invalid IP address",
      database_unavailable: "Database unavailable",
      database_error: "Database could not be read",
      dependency_unavailable: "GeoIP dependency unavailable",
      unavailable: "Lookup unavailable"
    };
    const note = "GeoIP gives an approximate network area. Device location and identity require independent evidence.";

    // Reuse in-flight requests and a bounded in-memory cache. No localStorage.
    const cache = new Map();
    const inFlight = new Map();
    const queue = [];
    let active = false, failureCount = 0, retryAt = 0, queueTimer;
    const succeeded = result => ["located", "non_public", "not_found", "invalid_ip"].includes(result.status);
    function drain() {
      clearTimeout(queueTimer);
      if (active || !queue.length) return;
      const next = queue[0];
      const delay = retryAt - Date.now();
      if (!next.priority && delay > 0) {
        queueTimer = setTimeout(drain, delay);
        return;
      }
      const task = queue.shift();
      active = true;
      requestLookup(task.ip).then(result => {
        if (succeeded(result)) {
          failureCount = 0;
          retryAt = 0;
        } else {
          const delayMs = [1000, 2000, 4000, 8000, 16000, 30000][Math.min(failureCount++, 5)];
          retryAt = Date.now() + Math.min(30000, Math.round(delayMs * (0.85 + 0.3 * Math.random())));
        }
        task.resolve(result);
      }).finally(() => { active = false; drain(); });
    }
    function schedule(ip, priority) {
      return new Promise(resolve => {
        const task = {ip, resolve, priority};
        if (priority) queue.unshift(task); else queue.push(task);
        drain();
      });
    }
    async function requestLookup(ip) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 10000);
      try {
        const response = await fetch("/api/geoip-lookup", {
          method: "POST", cache: "no-store", credentials: "same-origin",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({ip}), signal: controller.signal
        });
        const result = await response.json();
        if (!result || typeof result !== "object" || !Object.hasOwn(states, result.status)) {
          throw new Error("Unexpected API response (HTTP " + response.status + ").");
        }
        // Only documented non-success states may accompany an HTTP error.
        if (!response.ok && !["invalid_ip", "database_unavailable", "database_error", "dependency_unavailable"].includes(result.status)) {
          throw new Error("HTTP " + response.status);
        }
        return result;
      } catch (error) {
        return {
          ip, status: "unavailable",
          message: error.name === "AbortError" ? "Request timed out. Try again." : "Unable to read the local GeoIP API."
        };
      } finally {
        clearTimeout(timer);
      }
    }
    function lookup(ip, force = false) {
      const entry = cache.get(ip);
      if (!force && entry && entry.expires > Date.now()) return Promise.resolve(entry.value);
      if (inFlight.has(ip)) {
        if (force) {
          const index = queue.findIndex(task => task.ip === ip);
          if (index !== -1) {
            const [task] = queue.splice(index, 1);
            task.priority = true;
            queue.unshift(task);
            drain();
          }
        }
        return inFlight.get(ip);
      }
      const promise = schedule(ip, force).then(value => {
        const good = succeeded(value);
        cache.delete(ip);
        cache.set(ip, {value, receivedAt: new Date(), expires: Date.now() + (good ? 300000 : 20000)});
        while (cache.size > 256) cache.delete(cache.keys().next().value);
        return value;
      }).finally(() => inFlight.delete(ip));
      inFlight.set(ip, promise);
      return promise;
    }

    function locationName(result) {
      const parts = [result.city, result.region, result.country]
        .filter(value => typeof value === "string" && value.trim());
      return [...new Set(parts.map(value => value.trim()))].join(", ") || "Place name not provided";
    }
    function addDefinition(list, name, value) {
      list.append(node("dt", name), node("dd", value));
    }
    function detailsList(result) {
      const list = node("dl");
      list.className = "hgp-definitions";
      addDefinition(list, "Country (estimated)", label(result.country));
      addDefinition(list, "Region (estimated)", label(result.region));
      addDefinition(list, "City (estimated)", label(result.city));
      const lat = result.latitude, lon = result.longitude;
      const hasCoordinates = validNumber(lat) && validNumber(lon) && Math.abs(lat) <= 90 && Math.abs(lon) <= 180;
      addDefinition(list, "Coordinates (estimated)", hasCoordinates ? lat + ", " + lon : "Not provided");
      addDefinition(list, "Accuracy radius", validNumber(result.accuracy_radius_km) && result.accuracy_radius_km >= 0
        ? result.accuracy_radius_km + " km" : "Not provided");
      addDefinition(list, "Database build (UTC)", label(result.database_build_utc));
      addDefinition(list, "Provider", label(result.provider));
      return list;
    }
    const locationRead = new Map();
    function fillSource(cell, result) {
      if (!cell.isConnected) return;
      const recordedIp = cell.parentElement.cells[0].textContent.trim();
      const prior = mapState.results.get(recordedIp);
      const lastKnown = !succeeded(result) && prior && succeeded(prior);
      if (lastKnown) {
        mapState.staleResults.set(recordedIp, locationRead.get(recordedIp));
      } else {
        mapState.results.set(recordedIp, result);
        mapState.staleResults.delete(recordedIp);
        if (succeeded(result)) locationRead.set(recordedIp, cache.get(recordedIp)?.receivedAt || new Date());
      }
      notifyMap();
      cell.replaceChildren();
      if (lastKnown) {
        cell.append(node("p", "Lookup refresh failed. Last successful data: " + locationRead.get(recordedIp).toISOString() + "."));
        result = prior;
      }
      if (!succeeded(result)) {
        cell.append(node("span", states[result.status] || states.unavailable));
      } else if (result.status !== "located") {
        cell.append(node("span", states[result.status] || states.unavailable));
      } else {
        const details = node("details");
        details.append(node("summary", locationName(result) + " (estimated)"), detailsList(result), node("p", note));
        cell.append(details);
      }
      if (lastKnown || !succeeded(result)) {
        const retry = node("button", "Retry lookup");
        retry.type = "button";
        retry.addEventListener("click", () => {
          retry.disabled = true;
          cell.setAttribute("aria-busy", "true");
          lookup(recordedIp, true).then(value => fillSource(cell, value));
        });
        cell.append(retry);
      }
      cell.removeAttribute("aria-busy");
    }

    const tools = node("section");
    tools.id = "hhGeoIpTools";
    tools.append(node("h3", "IP address lookup"));
    tools.append(node("p", "Look up an address in the local GeoIP database. Results stay separate from recorded events."));
    const form = node("form");
    form.className = "hgp-form";
    const inputLabel = node("label", "IP address");
    inputLabel.htmlFor = "hhGeoIpInput";
    const input = node("input");
    input.id = "hhGeoIpInput";
    input.type = "text";
    input.placeholder = "Enter an IPv4 or IPv6 address";
    input.maxLength = 128;
    input.autocomplete = "off";
    input.spellcheck = false;
    input.required = true;
    const submit = node("button", "Look up IP");
    submit.id = "hhGeoIpSubmit";
    submit.type = "submit";
    const resultBox = node("div");
    resultBox.id = "hhGeoIpResult";
    resultBox.setAttribute("role", "status");
    resultBox.setAttribute("aria-live", "polite");
    resultBox.textContent = "No IP address has been looked up yet.";
    form.append(inputLabel, input, submit);
    tools.append(form, resultBox, node("p", note));
    root.append(tools);

    let testVersion = 0, lastManual = null;
    mapState.clearTest = () => {
      testVersion++;
      lastManual = null;
      mapState.test = null;
      input.value = "";
      submit.disabled = false;
      submit.textContent = "Look up IP";
      form.removeAttribute("aria-busy");
      resultBox.textContent = "Lookup cleared.";
      notifyMap();
    };
    form.addEventListener("submit", async event => {
      event.preventDefault();
      const ip = input.value.trim();
      if (!ip || submit.disabled) return;
      const version = ++testVersion;
      submit.disabled = true;
      submit.textContent = "Look up IP";
      form.setAttribute("aria-busy", "true");
      mapState.test = {ip, phase: "pending", result: null, previous: lastManual};
      notifyMap();
      const pending = node("p", "Looking up the address in the local GeoIP database…");
      if (lastManual) {
        resultBox.querySelector("[data-lookup-pending]")?.remove();
        pending.dataset.lookupPending = "1";
        resultBox.prepend(pending);
      } else resultBox.replaceChildren(pending);
      try {
        const result = await lookup(ip, true);
        if (version !== testVersion) return;
        const failed = !succeeded(result);
        if (!failed) {
          lastManual = result.status === "invalid_ip" ? null : {ip, result, receivedAt: new Date()};
        }
        mapState.test = {ip, phase: failed ? "error" : "result", result, previous: failed ? lastManual : null};
        notifyMap();
        if (failed && lastManual) {
          resultBox.querySelector("[data-lookup-pending]")?.remove();
          const stale = node("p", "Lookup failed. Last successful data: " + lastManual.ip + " · " +
            lastManual.receivedAt.toISOString() + ".");
          stale.dataset.lookupPending = "1";
          resultBox.prepend(stale);
          submit.textContent = "Retry lookup";
          return;
        }
        resultBox.replaceChildren(
          node("strong", "Manual lookup result"),
          node("p", "IP: " + (result.ip || ip)),
          node("p", states[result.status] || states.unavailable)
        );
        if (result.status === "located") resultBox.append(detailsList(result));
        if (result.status === "non_public") resultBox.append(node("p", "No public geographic location applies to this address."));
        if (failed) submit.textContent = "Retry lookup";
      } finally {
        if (version === testVersion) {
          form.removeAttribute("aria-busy");
          submit.disabled = false;
        }
      }
    });

    const header = rows.closest("table")?.tHead?.rows[0];
    const update = () => {
      mapState.sources = [...rows.rows].filter(row => row.cells.length >= 8).map((row, index) => {
        const number = Number(row.cells[2].textContent.trim());
        return {ip: row.cells[0].textContent.trim(),
          events: Number.isSafeInteger(number) && number >= 0 ? number : null,
          public_ip: row.cells[7].textContent.trim() === "Public",
          lookup_eligible: index < 100};
      });
      const activeIps = new Set(mapState.sources.map(source => source.ip));
      for (const ip of mapState.results.keys()) if (!activeIps.has(ip)) {
        mapState.results.delete(ip);
        mapState.staleResults.delete(ip);
        locationRead.delete(ip);
      }
      notifyMap();
      [...rows.rows].forEach((row, index) => {
        if (row.cells.length < 8) return;
        const old = row.querySelector("[data-hh-geo-cell]");
        const cell = old || node("td", "Looking up...");
        cell.dataset.hhGeoCell = "1";
        cell.className = "hgp-location";
        if (!old) row.append(cell);
        if (index >= 100) {
          cell.textContent = "Use the IP address lookup below for this source.";
          return;
        }
        const ip = row.cells[0].textContent.trim();
        if (row.cells[7].textContent.trim() !== "Public") {
          if (!old) fillSource(cell, {ip, status: "non_public"});
          return;
        }
        const entry = cache.get(ip);
        if (!old || (!inFlight.has(ip) && (!entry || entry.expires <= Date.now()))) {
          cell.setAttribute("aria-busy", "true");
          lookup(ip).then(result => fillSource(cell, result));
        }
      });
    };
    if (header && header.cells.length === 8) {
      const column = node("th", "Estimated location / GeoIP status");
      column.dataset.hhGeoHeading = "1";
      column.scope = "col";
      header.append(column);
      // Existing source_analysis.js replaces rows every 15 seconds. Watch
      // only direct row replacement, not edits to our own cells.
      new MutationObserver(update).observe(rows, {childList: true});
      document.addEventListener("honeyhive:source-read", update);
      update();
      const hint = node("p", "Location lookups use the local database. Up to 100 displayed sources are enriched; results are cached in this tab for up to 5 minutes. Reload to clear the cache after a database update.");
      hint.className = "hgp-hint";
      root.insertBefore(hint, tools);
    } else {
      tools.prepend(node("p", "Source table layout was not recognized; existing columns were left unchanged. Manual lookup is available below."));
    }

    const style = node("style");
    style.textContent = `
      #hhSources #hhGeoIpTools { margin-top:22px; padding:18px; border:1px solid #cbd5e1; border-radius:10px; background:#f8fafc; color:#17253a; }
      #hhSources #hhGeoIpTools h3 { margin:0 0 8px; }
      #hhSources .hgp-form { display:flex; gap:10px; align-items:center; flex-wrap:wrap; margin:16px 0; }
      #hhSources .hgp-form input { min-width:190px; flex:1; padding:10px; border:1px solid #94a3b8; border-radius:6px; background:white; color:#17253a; }
      #hhSources .hgp-form button { padding:10px 16px; border:0; border-radius:6px; background:#1d4ed8; color:white; cursor:pointer; }
      #hhSources .hgp-form button:disabled { opacity:.55; cursor:wait; }
      #hhSources #hhGeoIpResult { padding:12px; border-left:3px solid #64748b; background:white; color:#17253a; overflow-wrap:anywhere; }
      #hhSources .hgp-definitions { display:grid; grid-template-columns:minmax(120px, 1fr) minmax(100px, 2fr); gap:7px 14px; margin:12px 0; }
      #hhSources .hgp-definitions dt { font-weight:600; }
      #hhSources .hgp-definitions dd { margin:0; overflow-wrap:anywhere; }
      #hhSources .hgp-location { min-width:210px; max-width:380px; padding:10px; white-space:normal; overflow-wrap:anywhere; }
      #hhSources .hgp-location summary { cursor:pointer; }
      #hhSources .hgp-hint { font-size:13px; }
      @media(max-width:600px) { #hhSources .hgp-definitions { grid-template-columns:1fr; } }
    `;
    document.head.append(style);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
