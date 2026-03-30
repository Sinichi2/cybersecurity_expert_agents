/* ─── CyberSec Expert Agents — Frontend App ───────────────────────────────── */

const API_BASE = window.location.origin;
const WS_BASE  = API_BASE.replace(/^http/, "ws");

let ws       = null;
let running  = false;
let allFindings = [];

// ─── Utility ──────────────────────────────────────────────────────────────────

function now() {
  return new Date().toLocaleTimeString("en-US", { hour12: false });
}

function markdownToHtml(md) {
  if (!md) return "";
  return md
    // h1-h3
    .replace(/^### (.+)$/gm, "<h3>$1</h3>")
    .replace(/^## (.+)$/gm,  "<h2>$1</h2>")
    .replace(/^# (.+)$/gm,   "<h1>$1</h1>")
    // bold / italic
    .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
    .replace(/\*(.+?)\*/g,     "<em>$1</em>")
    // inline code
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    // code blocks
    .replace(/```[\w]*\n([\s\S]*?)```/g, "<pre><code>$1</code></pre>")
    // tables (basic)
    .replace(/^\|(.+)\|$/gm, (line) => {
      const cols = line.split("|").filter(c => c.trim() !== "");
      if (cols[0]?.trim().match(/^[-:]+$/)) return ""; // skip separator rows
      const tag = "td";
      return "<tr>" + cols.map(c => `<${tag}>${c.trim()}</${tag}>`).join("") + "</tr>";
    })
    .replace(/((<tr>.+<\/tr>\n?)+)/g, "<table>$1</table>")
    // bullets
    .replace(/^\s*[-*] (.+)$/gm, "<li>$1</li>")
    .replace(/(<li>.+<\/li>\n?)+/g, "<ul>$&</ul>")
    // numbered lists
    .replace(/^\d+\. (.+)$/gm, "<li>$1</li>")
    // paragraphs (double newlines)
    .replace(/\n\n/g, "</p><p>")
    .replace(/^(?!<[hul]|<pre|<table|<tr)(.+)$/gm, "$1")
    // wrap in p
    .replace(/^([^<\n].+)$/gm, (line) => {
      if (line.startsWith("<")) return line;
      return `<p>${line}</p>`;
    });
}

// ─── Status helpers ───────────────────────────────────────────────────────────

function setStatus(state) {
  const pill = document.getElementById("status-pill");
  pill.className = `pill pill-${state}`;
  pill.textContent = state.toUpperCase();
}

function setStep(step, state) {
  const el = document.getElementById(`step-${step}`);
  if (!el) return;
  el.className = `step ${state}`;
  const statusEl = document.getElementById(`status-${step}`);
  if (statusEl) statusEl.textContent = state;
}

function addAgentBadge(name, done = false) {
  const container = document.getElementById("active-agents");
  let badge = document.getElementById(`badge-${name}`);
  if (!badge) {
    badge = document.createElement("span");
    badge.id = `badge-${name}`;
    badge.className = `agent-badge ${done ? "badge-done" : "badge-running"}`;
    badge.textContent = name.replace(/_/g, " ");
    container.appendChild(badge);
  } else {
    badge.className = `agent-badge ${done ? "badge-done" : "badge-running"}`;
  }
}

// ─── Event log ────────────────────────────────────────────────────────────────

function logEvent(eventName, message, type = "") {
  const log = document.getElementById("event-log");
  const entry = document.createElement("div");
  entry.className = `log-entry ${type ? "log-" + type : ""}`;
  entry.innerHTML = `
    <span class="log-time">${now()}</span>
    <span class="log-event">${escHtml(eventName)}</span>
    <span class="log-msg">${escHtml(message)}</span>
  `;
  log.appendChild(entry);
  log.scrollTop = log.scrollHeight;
}

function escHtml(s) {
  if (typeof s !== "string") s = JSON.stringify(s) || "";
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

// ─── Findings rendering ───────────────────────────────────────────────────────

function severityBadgeClass(sev) {
  const map = {
    critical: "sev-badge-critical",
    high: "sev-badge-high",
    medium: "sev-badge-medium",
    low: "sev-badge-low",
    info: "sev-badge-info",
  };
  return map[sev?.toLowerCase()] || "sev-badge-info";
}

function renderFinding(f, index) {
  const sev = (f.severity || "info").toLowerCase();
  const card = document.createElement("div");
  card.className = "finding-card";
  card.dataset.sev = sev;

  card.innerHTML = `
    <div class="finding-header" onclick="toggleFinding(this)">
      <span class="sev-badge ${severityBadgeClass(sev)}">${escHtml(sev)}</span>
      <span class="finding-title">${escHtml(f.title || "Finding")}</span>
      <span class="finding-agent">${escHtml(f.agent || "")}</span>
      <span class="finding-chevron">&#9660;</span>
    </div>
    <div class="finding-body">
      ${f.description ? `
        <div class="finding-section">
          <div class="finding-section-title">Description</div>
          <p>${escHtml(f.description)}</p>
        </div>` : ""}
      ${f.location ? `
        <div class="finding-section">
          <div class="finding-section-title">Location</div>
          <div class="finding-location">${escHtml(f.location)}</div>
        </div>` : ""}
      ${f.evidence ? `
        <div class="finding-section">
          <div class="finding-section-title">Evidence</div>
          <pre class="finding-evidence">${escHtml(f.evidence)}</pre>
        </div>` : ""}
      ${f.recommendation ? `
        <div class="finding-section">
          <div class="finding-section-title">Recommendation</div>
          <div class="finding-recommendation">${escHtml(f.recommendation)}</div>
        </div>` : ""}
      ${f.references?.length ? `
        <div class="finding-section">
          <div class="finding-section-title">References</div>
          <ul>${f.references.map(r => `<li><a href="${escHtml(r)}" target="_blank" style="color:var(--accent)">${escHtml(r)}</a></li>`).join("")}</ul>
        </div>` : ""}
    </div>
  `;
  return card;
}

function toggleFinding(header) {
  header.closest(".finding-card").classList.toggle("expanded");
}

function appendFindings(findings) {
  const empty = document.getElementById("findings-empty");
  if (empty) empty.remove();

  const list = document.getElementById("findings-list");
  findings.forEach((f, i) => {
    const card = renderFinding(f, allFindings.length + i);
    list.appendChild(card);
  });
  allFindings.push(...findings);
}

function updateSeverityCounts(counts) {
  const bar = document.getElementById("summary-bar");
  bar.classList.remove("hidden");
  ["critical", "high", "medium", "low", "info"].forEach(sev => {
    const el = document.getElementById(`count-${sev}`);
    if (el) el.textContent = counts[sev] || 0;
  });
}

// ─── Main analysis flow ───────────────────────────────────────────────────────

function startAnalysis() {
  if (running) return;
  const query = document.getElementById("query-input").value.trim();
  if (!query) {
    alert("Please enter a query.");
    return;
  }

  // Gather specialist overrides
  const checked = [...document.querySelectorAll("#specialist-checkboxes input:checked")]
    .map(cb => cb.value);

  running = true;
  allFindings = [];

  // Reset UI
  document.getElementById("btn-analyse").disabled = true;
  document.getElementById("summary-bar").classList.add("hidden");
  document.getElementById("findings-list").innerHTML =
    '<div class="empty-state" id="findings-empty"><div class="empty-icon">&#9670;</div><p>Analysis in progress …</p></div>';
  document.getElementById("report-content").innerHTML =
    '<div class="empty-state"><div class="empty-icon">&#9670;</div><p>Generating report …</p></div>';
  document.getElementById("event-log").innerHTML = "";
  document.getElementById("active-agents").innerHTML = "";

  ["orchestrator", "specialists", "aggregator", "report"].forEach(s => setStep(s, ""));
  setStatus("running");
  logEvent("session_start", `Query: ${query.slice(0, 80)}`);

  // Open WebSocket
  const wsUrl = `${WS_BASE}/api/ws/analyse`;
  ws = new WebSocket(wsUrl);

  ws.onopen = () => {
    logEvent("ws_open", "WebSocket connected");
    ws.send(JSON.stringify({ query, specialists: checked.length ? checked : undefined }));
  };

  ws.onmessage = (evt) => {
    let msg;
    try { msg = JSON.parse(evt.data); } catch { return; }
    handleEvent(msg);
  };

  ws.onerror = (err) => {
    logEvent("ws_error", "WebSocket error — falling back to REST", "error");
    ws.close();
    runRest(query, checked);
  };

  ws.onclose = () => {
    logEvent("ws_close", "WebSocket closed");
    if (running) finishAnalysis();
  };
}

function handleEvent(msg) {
  const { event, agent, data, message } = msg;

  switch (event) {
    case "classified":
      setStep("orchestrator", "done");
      logEvent("classified", `Target: ${data?.target || "?"} | Priority: ${data?.priority || "?"}`);
      logEvent("routing_to", (data?.specialists_needed || []).join(", "));
      document.getElementById("target-display").textContent = `Target: ${data?.target || "?"}`;
      document.getElementById("priority-display").textContent = `Priority: ${(data?.priority || "?").toUpperCase()}`;
      setStep("specialists", "running");
      (data?.specialists_needed || []).forEach(a => addAgentBadge(a));
      break;

    case "agent_complete":
      addAgentBadge(agent, true);
      logEvent("agent_done", `${agent}: ${data?.findings_count || 0} findings`);
      if (data?.findings?.length) appendFindings(data.findings);
      break;

    case "aggregated":
      setStep("specialists", "done");
      setStep("aggregator", "done");
      if (data?.severity_counts) updateSeverityCounts(data.severity_counts);
      logEvent("aggregated", JSON.stringify(data?.severity_counts || {}));
      setStep("report", "running");
      break;

    case "report":
      setStep("report", "done");
      renderReport(data?.final_report || "");
      logEvent("report_ready", "Final report generated");
      break;

    case "done":
      finishAnalysis();
      break;

    case "error":
      logEvent("error", message || "Unknown error", "error");
      setStatus("error");
      finishAnalysis(true);
      break;
  }
}

function renderReport(markdown) {
  const el = document.getElementById("report-content");
  el.innerHTML = markdownToHtml(markdown);
}

function finishAnalysis(error = false) {
  running = false;
  document.getElementById("btn-analyse").disabled = false;
  setStatus(error ? "error" : "done");
  if (!error) {
    logEvent("analysis_complete", `${allFindings.length} total findings`, "done");
  }
  if (ws) {
    try { ws.close(); } catch {}
    ws = null;
  }
}

// ─── REST fallback (if WS is not available) ───────────────────────────────────

async function runRest(query, specialists) {
  logEvent("rest_fallback", "Using REST API …");
  setStep("orchestrator", "running");

  try {
    const res = await fetch(`${API_BASE}/api/analyse`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ query, specialists: specialists.length ? specialists : undefined }),
    });

    if (res.status === 429) {
      const body = await res.json();
      logEvent("rate_limited", body.detail, "error");
      finishAnalysis(true);
      return;
    }

    if (!res.ok) {
      const err = await res.text();
      logEvent("api_error", err, "error");
      finishAnalysis(true);
      return;
    }

    const data = await res.json();

    // Simulate the event stream from REST response
    if (data.target) {
      document.getElementById("target-display").textContent = `Target: ${data.target}`;
      document.getElementById("priority-display").textContent = `Priority: ${(data.priority || "?").toUpperCase()}`;
    }
    if (data.severity_counts) updateSeverityCounts(data.severity_counts);
    if (data.findings?.length) appendFindings(data.findings);
    if (data.final_report)     renderReport(data.final_report);

    setStep("orchestrator", "done");
    setStep("specialists", "done");
    setStep("aggregator", "done");
    setStep("report", "done");
    (data.specialists_used || []).forEach(a => addAgentBadge(a, true));
    logEvent("rest_done", `${data.total_findings} findings`);
    finishAnalysis();
  } catch (err) {
    logEvent("fetch_error", String(err), "error");
    finishAnalysis(true);
  }
}

// ─── Tab switching ────────────────────────────────────────────────────────────

function switchTab(name, btn) {
  document.querySelectorAll(".tab-content").forEach(el => el.classList.remove("active"));
  document.querySelectorAll(".tab").forEach(el => el.classList.remove("active"));
  document.getElementById(`tab-${name}`).classList.add("active");
  btn.classList.add("active");
}

// ─── Clear ────────────────────────────────────────────────────────────────────

function clearAll() {
  if (running && ws) ws.close();
  running = false;
  allFindings = [];
  document.getElementById("query-input").value = "";
  document.getElementById("btn-analyse").disabled = false;
  document.getElementById("summary-bar").classList.add("hidden");
  document.getElementById("findings-list").innerHTML =
    '<div class="empty-state" id="findings-empty"><div class="empty-icon">&#9670;</div><p>Submit a query to begin analysis</p></div>';
  document.getElementById("report-content").innerHTML =
    '<div class="empty-state"><div class="empty-icon">&#9670;</div><p>Report will appear after analysis completes</p></div>';
  document.getElementById("event-log").innerHTML = "";
  document.getElementById("active-agents").innerHTML = "";
  document.querySelectorAll("#specialist-checkboxes input").forEach(cb => cb.checked = false);
  ["orchestrator", "specialists", "aggregator", "report"].forEach(s => setStep(s, ""));
  setStatus("idle");
}
