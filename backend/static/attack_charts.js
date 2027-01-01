document.addEventListener("DOMContentLoaded", () => {
  const root = document.getElementById("hhCharts");
  if (!root) return;

  const period = document.getElementById("hhChartPeriod");
  const status = document.getElementById("hhChartStatus");
  const requests = window.HHPanelRequests;
  status.setAttribute("role", "status");
  const retry = document.createElement("button");
  retry.type = "button";
  retry.textContent = "Retry chart";
  retry.hidden = true;
  status.after(retry);
  const chartIds = ["hhChartTimeline", "hhChartServices", "hhChartRisks"];

  function draw(targetId, entries) {
    const box = document.getElementById(targetId);
    box.replaceChildren();

    if (!entries.length) {
      box.textContent = "No recorded events in this period.";
      return;
    }

    const max = Math.max(1, ...entries.map(x => x[1]));

    entries.forEach(([label, count]) => {
      const row = document.createElement("div");
      row.className = "hh-chart-row";

      const name = document.createElement("span");
      name.textContent = label;

      const track = document.createElement("div");
      track.className = "hh-chart-track";

      const fill = document.createElement("div");
      fill.className = "hh-chart-fill";
      fill.style.width = (count / max * 100) + "%";
      track.append(fill);

      const value = document.createElement("strong");
      value.textContent = count;

      row.append(name, track, value);
      box.append(row);
    });
  }

  const count = number => Number.isInteger(number) && number >= 0;
  let displayed = null;
  function drawSnapshot(data) {
    if (displayed === data) return;
    displayed = data;
    if (!data) {
      for (const id of chartIds) document.getElementById(id).replaceChildren();
      return;
    }
    draw("hhChartTimeline", data.timeline.map(bucket => [bucket.label, bucket.count]));
    draw("hhChartServices", [["SSH", data.service_counts.ssh], ["Web", data.service_counts.web],
      ["Database", data.service_counts.database]]);
    draw("hhChartRisks", [["High", data.risk_counts.High], ["Medium", data.risk_counts.Medium],
      ["Low", data.risk_counts.Low]]);
  }

  async function readChart({signal, key}) {
    const data = await requests.json("/api/chart-data?period=" + encodeURIComponent(key), {signal});
    if (!data || (data.period && data.period !== key) || !count(data.total_events) ||
        !Array.isArray(data.timeline) || !data.timeline.every(bucket => typeof bucket?.label === "string" && count(bucket.count)) ||
        !["ssh", "web", "database"].every(service => count(data.service_counts?.[service])) ||
        !["Low", "Medium", "High"].every(risk => count(data.risk_counts?.[risk]))) {
      requests.invalid();
    }
    return {...data, period: key};
  }

  function showRequest(state) {
    const pending = state.status === "pending";
    const label = period.options[period.selectedIndex].text;
    if (pending) period.setAttribute("aria-busy", "true");
    else period.removeAttribute("aria-busy");
    root.setAttribute("aria-busy", String(pending));
    retry.disabled = pending;
    retry.hidden = !state.error;
    drawSnapshot(state.data);

    const soc = window.HHSOC;
    if (state.status === "ready") {
      soc?.publish("charts", state.data, state.receivedAt);
    } else if (state.error) {
      soc?.fail("charts", state.error);
    } else if (pending && soc) {
      if (state.data && soc.get("charts").data?.period !== state.key) {
        soc.publish("charts", state.data, state.receivedAt);
      }
      if (state.manual || !state.data) soc.begin("charts", {discard: !state.data});
    }

    let message = status.textContent;
    if (state.error) {
      message = requests.describe(state, {noun: "chart for " + label});
    } else if (pending && (state.manual || !state.data)) {
      message = "Loading chart data for " + label + "…";
    } else if (state.status === "ready") {
      message = state.data.total_events + " recorded events · " + label + " · MYT";
    }
    if (message !== status.textContent) status.textContent = message;
  }

  const request = requests.create({key: period.value, read: readChart, onState: showRequest, pollMs: 10000});
  window.HHRefreshChart = () => request.refresh({manual: true});
  retry.addEventListener("click", window.HHRefreshChart);
  period.addEventListener("change", () => request.select(period.value, {delayMs: 150}));
  request.refresh();
});
