document.addEventListener("DOMContentLoaded", () => {
  const panels = [...document.querySelectorAll("details.hh-panel")];
  const find = name => panels.find(p =>
    p.querySelector(":scope > summary")?.textContent.trim() === name);

  const fast = find("Fast AI Security Investigation");
  const agent = find("Agentic AI Investigation");
  const verified = find("Verified Security Findings");
  const old = find("AI Security Report");

  if (!fast || !agent) {
    console.error("Investigation panels not found");
    return;
  }

  const box = document.createElement("details");
  box.id = "unifiedInvestigation";
  box.className = "hh-panel";
  box.open = true;
  box.innerHTML = "<summary>Security Investigation</summary>";
  (verified || old || fast).before(box);

  const body = document.createElement("div");
  body.style.padding = "14px";
  box.append(body);
  const evidence = document.createElement("div");
  evidence.style.cssText =
    "background:#f1f5f9;color:#17253a;padding:12px;border-radius:8px";
  body.append(evidence);

  const title = document.createElement("h3");
  title.textContent = "Verified Security Findings";
  evidence.append(title);

  if (verified) {
    verified.open = true;
    evidence.append(verified);
    verified.querySelector(":scope > summary").style.display = "none";
  } else {
    const pre = document.createElement("pre");
    pre.style.whiteSpace = "pre-wrap";
    evidence.append(pre);

    async function refresh() {
      try {
        let r = await fetch("/api/verified-report");
        if (r.ok) {
          const d = await r.json();
          if (d.status === "success") {
            pre.textContent = d.report;
            return;
          }
        }
        r = await fetch("/api/attacks");
        if (!r.ok) throw new Error("API unavailable");
        const d = await r.json();
        pre.textContent = JSON.stringify(d.summary, null, 2);
      } catch (e) {
        pre.textContent = "Unable to load findings: " + e.message;
      }
    }
    refresh();
    setInterval(refresh, 10000);
  }
  const tabs = document.createElement("div");
  tabs.style.cssText = "display:flex;gap:10px;margin:14px 0";
  body.append(tabs);

  const views = [document.createElement("div"),
                 document.createElement("div")];
  views.forEach(v => body.append(v));

  [fast, agent].forEach((p, i) => {
    p.open = true;
    views[i].append(p);
    p.style.cssText = "border:0;box-shadow:none;margin:0;padding:0";
    p.querySelector(":scope > summary").style.display = "none";
  });

  ["Fast Analysis", "Agentic Analysis"].forEach((name, i) => {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = name;
    tabs.append(button);

    button.addEventListener("click", () => {
      views.forEach((v, j) =>
        v.style.display = i === j ? "block" : "none");

      [...tabs.children].forEach((b, j) => {
        b.style.background = i === j ? "#2563eb" : "#e2e8f0";
        b.style.color = i === j ? "white" : "#17253a";
      });
    });
  });

  if (old) old.style.display = "none";
  tabs.firstChild.click();
  console.log("HoneyHive unified investigation loaded.");
});
