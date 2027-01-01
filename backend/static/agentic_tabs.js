(() => {
  function init() {
    const explorer = document.getElementById("hhOverallExplorer");
    if (!explorer || document.getElementById("hhAgentTabs")) return;
    const panel = explorer.closest("details.hh-panel");
    if (panel) {
      panel.id = "unifiedInvestigation";
      panel.open = true;
    }

    const el = (tag, text) => {
      const node = document.createElement(tag);
      if (text !== undefined) node.textContent = String(text);
      return node;
    };

    const root = el("section");
    root.id = "hhAgentTabs";
    explorer.append(root);

    const status = el("p", "Loading verified evidence...");
    status.setAttribute("role", "status");
    status.id = "hhExplorerStatus";
    const serviceStatus = el("p", "Loading service details...");
    serviceStatus.setAttribute("role", "status");
    serviceStatus.id = "hhExplorerServiceStatus";
    const nav = el("nav");
    nav.className = "hat-nav";
    const content = el("section");
    content.className = "hat-content";

    root.append(status, serviceStatus, nav, content);

    const names = ["SSH Sessions", "Web Login", "Database", "Timeline"];

    let data = null;
    let serviceDetails = null;
    let selected = 0;

    function formatTime(value) {
      if (!value) return "Not recorded";
      const date = new Date(value);
      if (Number.isNaN(date.getTime())) return String(value);
      return new Intl.DateTimeFormat("en-MY", {
        dateStyle: "medium",
        timeStyle: "medium",
        timeZone: "Asia/Kuala_Lumpur"
      }).format(date) + " MYT";
    }

    function addTable(headers, rows, target = content) {
      const box = el("div");
      box.className = "hat-table-wrap";
      const table = el("table");
      for (const [index, values] of [headers, ...rows].entries()) {
        const tr = el("tr");
        values.forEach(value => {
          const cell = el(index === 0 ? "th" : "td");
          if (value instanceof Node) cell.append(value);
          else cell.textContent = String(value ?? "-");
          tr.append(cell);
        });
        table.append(tr);
      }
      box.append(table);
      target.append(box);
    }

    function actionButton(label) {
      const button = el("button", label);
      button.type = "button";
      return button;
    }

    function pagedPanel({id, noun, limit, load, draw, filter}) {
      const panel = el("div");
      const controls = el("div");
      controls.className = "hhdb-actions";
      const previous = actionButton("Previous page");
      const next = actionButton("Next page");
      const refresh = actionButton(`Refresh ${noun}`);
      const notice = el("p");
      notice.setAttribute("role", "status");
      const rows = el("div");
      rows.id = id;
      if (filter) controls.append(filter);
      controls.append(refresh, previous, next);
      panel.append(controls, notice, rows);

      let displayed;
      let started = false;
      previous.disabled = next.disabled = true;
      const request = HHPanelRequests.create({
        async read({key, signal}) {
          const page = await load(key, signal);
          if (!Number.isSafeInteger(page?.total) || page.total < 0 || !records(page.events) ||
              page.events.length > limit || typeof page.has_more !== "boolean") HHPanelRequests.invalid();
          return page;
        },
        onState(state) {
          const pending = state.status === "pending";
          rows.setAttribute("aria-busy", String(pending));
          refresh.disabled = pending;
          if (state.status === "ready") {
            displayed = {key: state.key, page: state.data};
            rows.replaceChildren();
            draw(state.data.events, rows);
            const first = state.data.events.length ? state.key.offset + 1 : 0;
            const last = state.data.events.length ? state.key.offset + state.data.events.length : 0;
            HHPanelRequests.announce(notice, `Showing ${first}–${last} of ${state.data.total}`);
          } else if (pending) {
            HHPanelRequests.announce(notice, `Loading ${noun}…`);
          } else if (state.error) {
            HHPanelRequests.announce(notice, `Could not load ${noun}. ${state.error}` +
              (displayed ? " Still showing the last successful page." : ""));
          }
          previous.disabled = pending || !displayed?.key.offset;
          next.disabled = pending || !displayed?.page.has_more;
        },
      });
      const open = (offset = 0, snapshot = null) => {
        started = true;
        return request.select({offset, snapshot, service: filter?.value});
      };
      filter?.addEventListener("change", () => {
        if (displayed?.key.service !== filter.value) {
          displayed = null;
          rows.replaceChildren();
        }
        open();
      });
      function pageFromDisplayed(step) {
        if (displayed) open(displayed.key.offset + step * limit, displayed.page.snapshot);
      }
      previous.addEventListener("click", () => HHPanelRequests.preserveFocus(previous, () => pageFromDisplayed(-1), refresh));
      next.addEventListener("click", () => HHPanelRequests.preserveFocus(next, () => pageFromDisplayed(1), refresh));
      refresh.addEventListener("click", () => HHPanelRequests.preserveFocus(refresh, () => open()));
      return {panel, refresh: () => open(), start: () => { if (!started) open(); }};
    }

    const timelineService = el("select");
    timelineService.setAttribute("aria-label", "Timeline service");
    for (const [value, label] of [["all", "All services"], ["ssh", "SSH"], ["web", "Web Login"], ["database", "Database"]]) {
      const option = el("option", label);
      option.value = value;
      timelineService.append(option);
    }

    function databaseRows(sessions, target) {
      if (!sessions.length) {
        target.append(el("p", "No Database sessions on this page."));
        return;
      }
      addTable(["Session", "First seen (MYT)", "Source IP", "Events", "Outcome"], sessions.map(session => {
        const detail = el("details");
        const reference = session.session_id || session.reference || "Uncorrelated observation";
        const simulated = session.evidence_origin === "local_demo_preview";
        const outcomes = {simulated_acceptance: "Simulated login accepted", decoy_login_accepted: "Decoy login accepted",
          decoy_login_rejected: "Decoy login rejected", decoy_connection_failed: "Decoy connection failed"};
        const outcome = Object.hasOwn(outcomes, session.outcome) ? outcomes[session.outcome] : session.outcome.replaceAll("_", " ");
        detail.append(el("summary", reference));
        if (simulated) detail.append(el("p", "Local demo preview"));
        if (session.evidence_origin === "functional_decoy") detail.append(el("p", "MariaDB audit"));
        if (session.username) detail.append(el("p", "Attempted username: " + session.username));
        if (session.requested_database) detail.append(el("p", "Requested database: " + session.requested_database));
        detail.append(el("p", "Last seen: " + formatTime(session.last_seen)));
        if (session.timeline_truncated) detail.append(el("p", "Only the stored page of session events is shown."));
        if (window.HHSessionChat && session.session_id) {
          detail.append(HHSessionChat.button({service: "database", exactReference: session.session_id,
            source_ip: session.source_ip || ""}));
        }
        const timeline = el("ol");
        timeline.className = "hhdb-timeline";
        for (const event of session.timeline) {
          const row = el("li");
          row.append(el("strong", event.event_type || "Event"), el("p", formatTime(event.timestamp)));
          const operation = event.sql_operation || event.command_name;
          if (event.command_outcome === "table_read") {
            row.append(el("p", "Table read: " + [event.observed_schema, event.observed_table].filter(Boolean).join(".")));
          } else if (operation) row.append(el("p", [operation,
            event.command_outcome === "observed_only" ? "Observed only" : String(event.command_outcome || "").replaceAll("_", " ")
          ].filter(Boolean).join(" · ")));
          if (event.source_event_id) row.append(el("p", "Reference: " + event.source_event_id));
          timeline.append(row);
        }
        detail.append(timeline);
        return [detail, formatTime(session.first_seen), session.source_ip || "-", session.event_count, outcome];
      }), target);
    }

    const databasePage = pagedPanel({
      id: "hhExplorerDatabaseRows", noun: "Database sessions", limit: 25, draw: databaseRows,
      async load({offset}, signal) {
        const page = await HHPanelRequests.json(`/api/database-sessions?limit=25&offset=${offset}`, {signal});
        if (!records(page?.sessions) || page.sessions.some(session => typeof session.outcome !== "string" ||
          !records(session.timeline))) HHPanelRequests.invalid();
        return {events: page.sessions, total: page.total_groups, has_more: page.has_more};
      },
    });
    const timelinePage = pagedPanel({
      id: "hhExplorerTimelineRows", noun: "timeline", limit: 50, filter: timelineService,
      async load({service, offset, snapshot}, signal) {
        const params = new URLSearchParams({service, limit: 50, offset});
        if (snapshot != null) params.set("snapshot", snapshot);
        const page = await HHPanelRequests.json(`/api/investigation-timeline?${params}`, {signal});
        if (page?.service !== service || page.offset !== offset || typeof page.snapshot !== "string") HHPanelRequests.invalid();
        return page;
      },
      draw(events, target) {
        if (!events.length) {
          target.append(el("p", "No matching events in the timeline."));
          return;
        }
        addTable(["Time (MYT)", "Service", "Event Type", "Evidence source", "Reference"], events.map(event => [
          formatTime(event.timestamp), event.service, event.event_type,
          event.evidence_origin === "local_demo_preview" ? "Local demo preview" :
            event.evidence_origin === "functional_decoy" ? "Active decoy" : "Captured",
          event.source_event_id || event.session_id || "-",
        ]), target);
      },
    });
    const databaseSummary = el("div");

    function render() {
      if (selected === 3 && content.contains(timelinePage.panel)) return;
      if (selected === 2) {
        databaseSummary.replaceChildren();
        window.HHEvidenceMetrics?.render(databaseSummary, "database", data?.service_metrics);
        databaseSummary.append(el("h4", "Database Sessions"));
        if (!content.contains(databasePage.panel)) content.replaceChildren(databaseSummary, databasePage.panel);
        databasePage.start();
        return;
      }
      content.replaceChildren();
      if (selected === 3) {
        content.append(el("h4", "Event Timeline"), timelinePage.panel);
        timelinePage.start();
        return;
      }
      if (!data) return;

      if (selected === 0) {
        window.HHEvidenceMetrics?.render(content, "ssh", data.service_metrics);
        content.append(el("h4", "SSH Session Review"));
        const sessions = data.ssh_sessions || [];
        content.append(el("p",
          sessions.length + " recorded sessions. Select a session to review its counts."));

        addTable(
          ["Session", "Events", "Success", "Failed", "Commands", "Flagged"],
          sessions.map(s => {
            const detail = el("details");
            detail.append(
              el("summary", s.session_id),
              el("p", "Simulated successful logins: " + s.simulated_logins),
              el("p", "Failed logins: " + s.failed_logins),
              el("p", "Rule-flagged commands: " + s.rule_flagged_commands)
            );
            if (window.HHSessionChat) {
              const selection = typeof s.session_reference === "string" && s.session_reference
                ? {service: "ssh", exactReference: s.session_reference}
                : {service: "ssh", search: s.session_id};
              detail.append(HHSessionChat.button(selection));
            }
            return [
              detail, s.events, s.simulated_logins,
              s.failed_logins, s.commands, s.rule_flagged_commands
            ];
          })
        );
        content.append(el("p",
          "For actual SSH commands and event sequences, use SSH Session Analysis below."));

      } else if (selected === 1) {
        window.HHEvidenceMetrics?.render(content, "web", data.service_metrics);
        content.append(el("h4", "Individual Web Login Attempts"));

        if (serviceDetails) {
          addTable(
            ["Attempt ID", "Time (MYT)", "Source IP",
             "Username", "Event", "Stored Risk"],
            (serviceDetails.web_attempts || []).map(a => {
              const detail = el("details");
              const event = a.event_type === "web.login.accepted"
                ? (a.evidence_origin === "functional_decoy" ? "Decoy login accepted" : "Simulated login accepted") :
                a.event_type === "web.login.failed" ? "Login failed" : a.event_type || "-";
              const outcome = a.evidence_origin === "local_demo_preview" ? `${event} · Local demo preview` : event;
              detail.append(
                el("summary", String(a.attempt_id || "-").slice(0, 12)),
                el("p", "Full attempt ID: " + (a.attempt_id || "-")),
                el("p", "Reference ID: " + (a.reference_id || "-")),
                el("p", "Result: " + outcome)
              );
              if (window.HHSessionChat && a.attempt_id) detail.append(HHSessionChat.button({service:'web', kind:'event', reference:a.attempt_id, source_ip:a.source_ip || ''}));
              return [
                detail, formatTime(a.timestamp),
                a.source_ip || "-", a.username || "-",
                outcome, a.risk_level || "-"
              ];
            })
          );
          content.append(el("p",
            "Each row is one recorded login attempt, not a browser session. " +
            "Passwords are not displayed."));
        } else {
          content.append(el("p", "Attempt details unavailable."));
        }
      }
    }
    const buttons = names.map((name, i) => {
      const button = el("button", name);
      button.type = "button";
      button.addEventListener("click", () => {
        selected = i;
        buttons.forEach((b, j) =>
          b.classList.toggle("hat-active", i === j));
        render();
      });
      nav.append(button);
      return button;
    });
    buttons[0].classList.add("hat-active");

    const records = values => Array.isArray(values) && values.every(value =>
      value && typeof value === "object" && !Array.isArray(value));
    const detailsValid = value => records(value?.web_attempts) && records(value.database_sessions) &&
      value.database_sessions.every(item => item.event_types == null || Array.isArray(item.event_types));
    const evidenceValid = value => Number.isSafeInteger(value?.verified?.total_events) &&
      value.verified.total_events >= 0 && records(value.ssh_sessions) &&
      (value.recent_timeline == null || records(value.recent_timeline)) &&
      (value.database_investigation?.status !== "available" ||
        (records(value.database_investigation.sessions) && value.database_investigation.counts));
    const states = {investigation: {status: "idle"}, details: {status: "idle"}};
    function publish(which, state) {
      states[which] = state;
      const investigation = which === "investigation";
      const regionStatus = investigation ? status : serviceStatus;
      const retry = investigation ? evidenceRetry : detailsRetry;
      const count = investigation ? state.data?.verified.total_events : state.data?.web_attempts.length;
      HHPanelRequests.announce(regionStatus, HHPanelRequests.describe(state, {
        noun: investigation ? "investigation evidence" : "Web and Database service details",
        count: investigation && Number.isSafeInteger(count) ? `${count} recorded events` :
          state.data ? `${count} Web attempts and ${state.data.database_sessions.length} Database groups` : undefined,
      }));
      retry.hidden = !state.error;
      retry.disabled = state.status === "pending";
      const busy = Object.values(states).some(value => value.status === "pending");
      refreshButton.disabled = busy;
      content.setAttribute("aria-busy", String(busy));
      let changed = false;
      if (state.status === "ready") {
        if (investigation) {
          changed = data !== state.data;
          data = state.data;
        } else {
          changed = serviceDetails !== state.data;
          serviceDetails = state.data;
        }
      }
      if (changed) render();
      if (window.HHSOC) {
        if (window.HHSOC.serviceState) {
          HHSOC.serviceState({investigation: data, details: serviceDetails, requests: {...states}});
        } else {
          if (changed) HHSOC.publish("services", {investigation: data, details: serviceDetails, requests: {...states}});
          if (busy) HHSOC.begin("services");
          else {
            const failure = Object.values(states).find(value => value.status === "error");
            if (failure) HHSOC.fail("services", failure.error || "Unable to read service evidence.");
          }
        }
      }
    }

    const refreshButton = el("button", "Refresh Explorer");
    refreshButton.type = "button";
    const evidenceRetry = el("button", "Retry investigation evidence");
    const detailsRetry = el("button", "Retry Web and Database service details");
    for (const retry of [evidenceRetry, detailsRetry]) {
      retry.type = "button";
      retry.hidden = true;
    }
    function reader(endpoint, validate, key, pollMs) {
      return HHPanelRequests.create({
        pollMs,
        retry: true,
        async read({signal}) {
          const value = await HHPanelRequests.json(endpoint, {signal});
          if (!validate(value)) throw new Error("Invalid evidence response");
          return value;
        },
        onState: state => publish(key, state),
      });
    }
    const explorationRequest = reader("/api/investigation-details", evidenceValid, "investigation", 10000);
    const serviceRequest = reader("/api/service-details", detailsValid, "details");
    function bindRetry(button, request) {
      button.addEventListener("click", () => HHPanelRequests.preserveFocus(button,
        () => request.refresh({manual: true}), refreshButton));
    }
    bindRetry(evidenceRetry, explorationRequest);
    bindRetry(detailsRetry, serviceRequest);
    function refresh(manual) {
      if (manual) document.dispatchEvent(new Event("honeyhive:refresh-database"));
      const pending = [explorationRequest.refresh({manual}), serviceRequest.refresh({manual})];
      if (manual && selected === 2) pending.push(databasePage.refresh());
      if (manual && selected === 3) pending.push(timelinePage.refresh());
      return Promise.all(pending);
    }
    window.HHRefreshExplorer = () => refresh(true);
    refreshButton.addEventListener("click", () => HHPanelRequests.preserveFocus(refreshButton, window.HHRefreshExplorer));
    root.insertBefore(refreshButton, nav);
    root.insertBefore(evidenceRetry, nav);
    root.insertBefore(detailsRetry, nav);

    const css = el("style");
    css.textContent = `
      #hhAgentTabs { margin:16px 0; }
      .hat-metrics { display:grid;grid-template-columns:
        repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:12px 0; }
      .hat-metric { border:1px solid #dbe2ea;border-radius:8px;
        padding:14px;background:#f8fafc; }
      .hat-metric strong { display:block;font-size:24px; }
      .hat-metric span { display:block;font-size:12px;margin-top:5px; }
      .hat-nav { display:flex;flex-wrap:wrap;gap:8px;margin:16px 0; }
      .hat-nav button { background:#e2e8f0;color:#17253a;
        border:0;border-radius:7px;padding:10px 13px;cursor:pointer; }
      .hat-nav button.hat-active { background:#2563eb;color:white; }
      .hat-content { padding:15px;border:1px solid #dbe2ea;
        border-radius:9px;margin-bottom:15px; }
      .hat-table-wrap { max-height:370px;overflow:auto; }
      .hat-table-wrap table { width:100%;border-collapse:collapse;
        min-width:650px; }
      .hat-table-wrap th,.hat-table-wrap td { padding:10px;
        text-align:left;border-bottom:1px solid #dbe2ea; }
      .hat-table-wrap th { position:sticky;top:0;
        background:#17253a;color:white; }
      #hhAgentTabs > details { margin-top:16px; }
      #hhAgentTabs > details > summary { cursor:pointer;padding:12px; }
    `;
    document.head.append(css);

    refresh(false);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
