/* HoneyHive verified Web and Database cards, using the read-only investigation endpoint. */
document.addEventListener("DOMContentLoaded", function () {
  const ssh = document.getElementById("fastSuccessLogins");
  if (!ssh || document.getElementById("hhServiceMetrics")) return;
  const labels = [
    ["fastSuccessLogins", "SSH simulated successful logins"],
    ["fastFailedLogins", "SSH failed logins"],
    ["fastCommands", "SSH captured commands"],
    ["fastSuspicious", "SSH rule-flagged commands"]
  ];
  labels.forEach(([id, label]) => {
    const el = document.getElementById(id);
    if (el && el.nextElementSibling) el.nextElementSibling.textContent = label;
  });
  document.querySelectorAll("h3,h4").forEach(h => {
    if (h.textContent.trim() === "AI Interpretation (Advisory)")
      h.textContent = "Verified Security Report and Review Actions";
  });
  document.querySelectorAll("p").forEach(p => {
    if (p.textContent.trim() === "Powered by local Ollama Llama 3.2")
      p.textContent = "Ollama-assisted tool selection (when available) and verified Python investigation";
  });
  const block = document.createElement("section");
  block.id = "hhServiceMetrics";
  block.style.cssText = "margin:16px 0;padding:12px;border:1px solid #dce2ea;border-radius:10px";
  const heading = document.createElement("h3");
  heading.textContent = "Web and Database Honeypot Evidence";
  block.append(heading);
  const grid = document.createElement("div");
  grid.style.cssText = "display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px";
  const cards = [
    ["hhWebFailures", "Web failed logins"],
    ["hhWebUsers", "Attempted usernames"],
    ["hhDbConnections", "Database connections"],
    ["hhDbHandshakes", "DB handshake responses"]
  ];
  cards.forEach(([id, label]) => {
    const card = document.createElement("div");
    card.style.cssText = "border:1px solid #e2e8f0;border-radius:8px;padding:12px;background:white";
    const count = document.createElement("strong");
    count.id = id; count.textContent = "-";
    count.style.cssText = "display:block;font-size:24px";
    const desc = document.createElement("span");
    desc.textContent = label;
    card.append(count, desc); grid.append(card);
  });
  block.append(grid);
  const note = document.createElement("p");
  note.textContent = "Recorded source IPs may be Docker gateway addresses, not unique attackers.";
  note.style.cssText = "font-size:12px;color:#64748b";
  block.append(note);
  const row = ssh.parentElement && ssh.parentElement.parentElement;
  if (row && row.parentElement && row.tagName === "DIV") row.insertAdjacentElement("afterend", block);
  else (ssh.closest("details") || ssh.parentElement).appendChild(block);
  async function refresh() {
    try {
      const r = await fetch("/api/investigation-details", {cache:"no-store"});
      if (!r.ok) throw new Error("HTTP " + r.status);
      const d = await r.json();
      const web = d.verified.web_findings || {};
      const db = d.verified.database_findings || {};
      const counts = {
        hhWebFailures: web.failed_login_attempts,
        hhWebUsers: web.distinct_attempted_usernames,
        hhDbConnections: db.connections,
        hhDbHandshakes: db.handshake_responses
      };
      for (const [id, val] of Object.entries(counts)) {
        const el = document.getElementById(id);
        if (el) el.textContent = val ?? 0;
      }
    } catch (err) { console.error("HoneyHive service metrics:", err); }
  }
  refresh();
  setInterval(refresh, 10000);
});

/* Separate SSH, Web and Database evidence sections */
document.addEventListener("DOMContentLoaded", () => {
  const ssh = document.getElementById("fastSuccessLogins");
  const webBlock = document.getElementById("hhServiceMetrics");

  if (!ssh || !webBlock) return;
  if (document.getElementById("hhSshSection")) return;

  // 1. SSH section
  const sshRow = ssh.parentElement.parentElement;
  const sshSection = document.createElement("section");

  sshSection.id = "hhSshSection";
  sshSection.style.cssText = webBlock.style.cssText;

  const sshHeading = document.createElement("h3");
  sshHeading.textContent = "SSH Honeypot Evidence";

  sshRow.before(sshSection);
  sshSection.append(sshHeading, sshRow);

  // 2. Web section
  webBlock.querySelector("h3").textContent =
    "Web Login Honeypot Evidence";

  const webGrid = webBlock.querySelector("div");

  // 3. Database section
  const dbSection = document.createElement("section");
  dbSection.id = "hhDatabaseSection";
  dbSection.style.cssText = webBlock.style.cssText;

  const dbHeading = document.createElement("h3");
  dbHeading.textContent = "Database Honeypot Evidence";

  const dbGrid = document.createElement("div");
  dbGrid.style.cssText = webGrid.style.cssText;

  ["hhDbConnections", "hhDbHandshakes"].forEach(id => {
    const element = document.getElementById(id);
    if (element) dbGrid.appendChild(element.parentElement);
  });

  dbSection.append(dbHeading, dbGrid);
  webBlock.after(dbSection);

  console.log("HoneyHive: Three evidence sections ready.");
});
