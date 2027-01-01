
/*
 * HoneyHive Attack Log Explorer
 * Client-side searching, filtering and pagination.
 */

(function () {
    "use strict";

    const PAGE_SIZE = 10;

    let allEvents = [];
    let currentPage = 1;
    let refreshButton, refreshStatus, retry;
    let hadSnapshot = false, hadError = false;
    const requests = window.HHPanelRequests;

    const $ = id => document.getElementById(id);

    // SOC presentation bridge; original API, polling and controls are retained.
    let socOptions = {period: "all", sort: "original"};
    window.HoneyHiveEventView = Object.freeze({
        setOptions(options = {}) {
            if (!["all", "24h", "7d", "30d"].includes(options.period)) options.period = "all";
            if (!["original", "newest", "oldest", "risk", "service"].includes(options.sort)) options.sort = "original";
            socOptions = {period: options.period, sort: options.sort};
            currentPage = 1;
            render();
        }
    });

    function getFilteredEvents() {
        const query = $("attackSearch").value.trim().toLowerCase();
        const service = $("attackServiceFilter").value;
        const risk = $("attackRiskFilter").value;

        const matched = allEvents.filter(event => {
            const serviceValue = String(event.service || "").toLowerCase();
            const riskValue = String(event.risk || "").toLowerCase();

            const matchesService =
                service === "all" || serviceValue === service;

            const matchesRisk =
                risk === "all" || riskValue === risk;

            const searchable = [
                event.timestamp,
                event.src_ip,
                event.service,
                event.eventid,
                event.username,
                event.command,
                event.session_id,
                event.source_event_id
            ].map(value => String(value ?? "")).join(" ").toLowerCase();

            return matchesService &&
                   matchesRisk &&
                   searchable.includes(query);
        });
        if (document.documentElement.classList.contains("hh-soc") && window.HHSOC) {
            return HHSOC.orderEvents(HHSOC.limitTime(matched, socOptions.period), socOptions.sort);
        }
        return matched;
    }

    function render() {
        const filtered = getFilteredEvents();
        const totalPages = Math.max(
            1,
            Math.ceil(filtered.length / PAGE_SIZE)
        );

        currentPage = Math.min(currentPage, totalPages);

        const start = (currentPage - 1) * PAGE_SIZE;
        const pageEvents = filtered.slice(start, start + PAGE_SIZE);

        const table = $("attackTable");
        table.replaceChildren();

        for (const event of pageEvents) {
            const row = table.insertRow();
            // Never expose arbitrary event fields or credential values to a drawer.
            if (window.HHSOC) row.hhEvidence = HHSOC.safeEvent(event);

            const values = [
                event.timestamp,
                event.src_ip,
                event.service,
                event.eventid,
                event.username,
                "[REDACTED]",
                event.command,
                event.risk
            ];

            values.forEach(value => {
                const cell = row.insertCell();
                cell.textContent = value ?? "-";
            });

            const risk = String(event.risk || "").toLowerCase();

            if (["high", "medium", "low"].includes(risk)) {
                row.cells[7].classList.add("risk-" + risk);
            }
        }

        if (pageEvents.length === 0) {
            const row = table.insertRow();
            const cell = row.insertCell();
            cell.colSpan = 8;
            cell.textContent = "No matching attack events.";
        }

        $("attackPageInfo").textContent =
            `Page ${currentPage} of ${totalPages}`;

        $("attackResultCount").textContent =
            `${filtered.length} matching events`;

        $("attackPrevBtn").disabled = currentPage === 1;
        $("attackNextBtn").disabled = currentPage >= totalPages;
    }

    const counters = {totalEvents: "total", highRisk: "high", mediumRisk: "medium", lowRisk: "low",
        sshCount: "ssh", webCount: "web", databaseCount: "database"};

    async function readEvents({signal}) {
        const data = await requests.json("/api/attacks", {signal});
        if (!Array.isArray(data?.events) || !data.events.every(event => event && typeof event === "object" &&
            !Array.isArray(event)) || !Object.values(counters).every(key =>
            Number.isInteger(data.summary?.[key]) && data.summary[key] >= 0)) {
            requests.invalid();
        }
        return data;
    }

    function announce(message) {
        requests.announce(refreshStatus, message);
    }

    function showRequest(state) {
        const pending = state.status === "pending";
        if (refreshButton) refreshButton.disabled = pending;
        retry.disabled = pending;
        retry.hidden = !state.error;
        $("attackTable").setAttribute("aria-busy", String(pending));
        if (pending) {
            if (state.manual && state.error) {
                announce(requests.describe(state, {noun: "events"}));
            } else if (!state.error && (state.manual || !hadSnapshot)) {
                if (window.HHSOC) HHSOC.begin("events");
                announce("Refreshing recorded events…");
            }
            return;
        }
        if (state.status === "error") {
            if (window.HHSOC) HHSOC.fail("events", state.error);
            hadError = true;
            announce(requests.describe(state, {noun: "events"}));
            if (!hadSnapshot && !$("attackTable").dataset.unavailable) {
                const table = $("attackTable");
                table.replaceChildren();
                const cell = table.insertRow().insertCell();
                cell.colSpan = 8;
                cell.textContent = "Event records are unavailable.";
                table.dataset.unavailable = "true";
            }
            return;
        }
        if (state.status !== "ready") return;
        const {events, summary} = state.data;
        allEvents = events;
        if (window.HHSOC) HHSOC.publish("events", state.data, state.receivedAt);
        for (const [id, key] of Object.entries(counters)) {
            if ($(id)) $(id).textContent = summary[key];
        }
        render();
        if (state.manual || hadError || !hadSnapshot) announce(requests.describe(state, {noun: "events", count: events.length}));
        hadSnapshot = true;
        hadError = false;
    }

    function initialize() {
        if (!$("attackTable") || !$("attackSearch")) {
            return;
        }

        for (const id of [
            "attackSearch",
            "attackServiceFilter",
            "attackRiskFilter"
        ]) {
            $(id).addEventListener(
                id === "attackSearch" ? "input" : "change",
                () => {
                    currentPage = 1;
                    render();
                }
            );
        }

        $("attackPrevBtn").addEventListener("click", () => {
            if (currentPage > 1) {
                currentPage--;
                render();
            }
        });

        $("attackNextBtn").addEventListener("click", () => {
            currentPage++;
            render();
        });

        refreshButton = document.querySelector('button[onclick*="loadAttacks"]');
        refreshStatus = document.createElement("p");
        refreshStatus.id = "hhEventRefreshStatus";
        refreshStatus.setAttribute("role", "status");
        (refreshButton || $("attackSearch")).after(refreshStatus);
        retry = document.createElement("button");
        retry.id = "hhEventRetry";
        retry.type = "button";
        retry.textContent = "Retry events";
        retry.hidden = true;
        refreshStatus.after(retry);
        const request = requests.create({read: readEvents, onState: showRequest, pollMs: 5000});
        const refresh = control => requests.preserveFocus(control, () => request.refresh({manual: true}), refreshButton);
        window.loadAttacks = () => refresh(refreshButton);
        retry.addEventListener("click", () => refresh(retry));
        for (const id of Object.keys(counters)) {
            if ($(id)) $(id).textContent = "—";
        }
        request.refresh();
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", initialize);
    } else {
        initialize();
    }
})();

