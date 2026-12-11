const form = document.querySelector("#playbookForm");
const statusBox = document.querySelector("#status");
const timeline = document.querySelectorAll("#timeline li");
const severityBadge = document.querySelector("#severityBadge");
const scoreMeter = document.querySelector(".score-meter");
const exportPdfButton = document.querySelector("#exportPdfButton");
let latestResult = null;

exportPdfButton.addEventListener("click", () => {
  if (latestResult) {
    exportIncidentPdf(latestResult);
  }
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  setStatus("Live scanning in progress...");
  markTimeline(0);

  const data = new FormData(form);
  const file = document.querySelector("#emailFile").files[0];
  if (!file) {
    data.delete("email_file");
  }

  try {
    const response = await fetch("/api/run", {
      method: "POST",
      body: data,
    });

    if (!response.ok) {
      const problem = await response.json();
      throw new Error(problem.detail || "Playbook failed");
    }

    const result = await response.json();
    markTimeline(timeline.length);
    renderResult(result);
    setStatus("Playbook completed successfully");
  } catch (error) {
    setStatus(error.message);
  }
});

function setStatus(text) {
  statusBox.textContent = text;
}

function markTimeline(count) {
  timeline.forEach((item, index) => {
    item.classList.toggle("done", index < count);
  });
}

function renderResult(result) {
  latestResult = result;
  exportPdfButton.disabled = false;
  document.querySelector("#incidentId").textContent = result.incident_id;
  document.querySelector("#riskScore").textContent = `${result.risk.score}/100`;
  document.querySelector("#runtime").textContent = `${result.execution_seconds}s`;
  scoreMeter.style.setProperty("--score", result.risk.score);

  const severity = result.risk.severity.toLowerCase();
  severityBadge.textContent = result.risk.severity;
  severityBadge.className = `badge ${severity}`;

  renderIocs(result.parsed_email);
  renderIntel(result.enrichments);
  renderActions(result.actions, result);
  renderEventLog(result);
  renderTicket(result);
  loadRecentIncidents();
}

function renderIocs(email) {
  const rows = [];
  email.urls.forEach((value) => rows.push(["URL", value]));
  email.domains.forEach((value) => rows.push(["Domain", value]));
  email.emails.forEach((value) => rows.push(["Email", value]));
  email.attachments.forEach((item) =>
    rows.push([
      "Attachment",
      `${item.filename} | ${item.risk_level} | sha256=${item.sha256.slice(0, 24)}...`,
    ])
  );

  document.querySelector("#iocTable").innerHTML = rows.length
    ? rows.map(([type, value]) => `<tr><td>${escapeHtml(type)}</td><td>${escapeHtml(value)}</td></tr>`).join("")
    : '<tr><td colspan="2">No IoCs extracted.</td></tr>';
}

function renderIntel(enrichments) {
  document.querySelector("#intelTable").innerHTML = enrichments.length
    ? enrichments
        .map(
          (item) =>
            `<tr>
              <td>${escapeHtml(item.ioc)}</td>
              <td>${escapeHtml(item.source)}</td>
              <td><span class="mini-badge ${escapeHtml(item.verdict)}">${escapeHtml(item.verdict)}</span></td>
              <td>${item.score}</td>
              <td>${escapeHtml(formatDetails(item.details))}</td>
            </tr>`
        )
        .join("")
    : '<tr><td colspan="5">No enrichment results.</td></tr>';
}

function renderActions(actions, result) {
  const groups = [
    ["Email Quarantined", actions.find((action) => action.action === "quarantine_email")],
    ["URL Blocked", summarizeBlockActions(actions)],
    ["Ticket Created", actions.find((action) => action.action === "create_jira_ticket" || action.action === "create_ticket")],
    ["Alert Sent", actions.find((action) => action.action === "notify_soc")],
    ["Report Generated", { status: "success", details: basename(result.report_markdown), target: result.incident_id }],
  ];

  document.querySelector("#actionCards").innerHTML = groups
    .map(([label, action]) => {
      const status = action ? action.status : "skipped";
      const details = action ? action.details : "No action required";
      return `
        <div class="action-card ${escapeHtml(status)}">
          <span>${escapeHtml(label)}</span>
          <strong>${escapeHtml(status.toUpperCase())}</strong>
          <small>${escapeHtml(details)}</small>
        </div>
      `;
    })
    .join("");
}

function renderEventLog(result) {
  const now = new Date();
  const stamp = (offsetSeconds) => {
    const date = new Date(now.getTime() + offsetSeconds * 1000);
    return date.toLocaleTimeString("en-GB", { hour12: false });
  };
  const blocks = result.actions.filter((action) => action.action === "block_ioc").length;
  const ticket = result.actions.find((action) => action.action === "create_jira_ticket" || action.action === "create_ticket");
  document.querySelector("#eventLog").innerHTML = [
    [0, `email parsed from ${result.parsed_email.sender}`],
    [1, `${result.parsed_email.urls.length + result.parsed_email.domains.length + result.parsed_email.attachments.length} IoC(s) extracted`],
    [2, `${result.enrichments.length} threat intel enrichment result(s) received`],
    [3, `risk decision ${result.risk.severity} with score ${result.risk.score}/100`],
    [4, `${blocks} IoC(s) staged for proxy block`],
    [5, ticket ? `${ticket.action} status ${ticket.status}` : "ticket not required"],
    [6, `report written to ${basename(result.report_markdown)}`],
  ]
    .map(([offset, text]) => `<p><span>${stamp(offset)}</span> ${escapeHtml(text)}</p>`)
    .join("");
}

function renderTicket(result) {
  const jsonName = basename(result.report_json);
  const mdName = basename(result.report_markdown);
  document.querySelector("#ticketSummary").className = "ticket";
  document.querySelector("#ticketSummary").innerHTML = `
    <div><strong>${escapeHtml(result.risk.recommendation)}</strong></div>
    <div>
      <span class="metric-label">Analyst Notes</span>
      <ul>${result.risk.reasons.map((reason) => `<li>${escapeHtml(reason)}</li>`).join("")}</ul>
    </div>
    <div>
      <span class="metric-label">Response Handling</span>
      <ul>${result.actions.map((action) => `<li>${escapeHtml(action.action)}: ${escapeHtml(action.details)}</li>`).join("")}</ul>
    </div>
    <div class="report-links">
      <a href="/reports/${encodeURIComponent(jsonName)}" target="_blank">JSON Evidence</a>
      <a href="/reports/${encodeURIComponent(mdName)}" target="_blank">Analyst Report</a>
    </div>
  `;
}

async function loadRecentIncidents() {
  try {
    const response = await fetch("/api/incidents?limit=5");
    if (!response.ok) {
      return;
    }
    const data = await response.json();
    const rows = data.incidents || [];
    document.querySelector("#recentIncidents").innerHTML = rows.length
      ? rows
          .map(
            (incident) => `
              <tr>
                <td>${escapeHtml(incident.incident_id)}</td>
                <td><span class="mini-badge ${escapeHtml(incident.severity.toLowerCase())}">${escapeHtml(incident.severity)}</span></td>
                <td>${incident.risk_score}/100</td>
                <td>${escapeHtml(incident.subject)}</td>
              </tr>
            `
          )
          .join("")
      : '<tr><td colspan="4">No stored incidents yet.</td></tr>';
  } catch {
    document.querySelector("#recentIncidents").innerHTML = '<tr><td colspan="4">Incident store unavailable.</td></tr>';
  }
}

loadRecentIncidents();

function basename(path) {
  return path.split(/[\\/]/).pop();
}

function summarizeBlockActions(actions) {
  const blocks = actions.filter((action) => action.action === "block_ioc");
  if (!blocks.length) {
    return null;
  }
  const degraded = blocks.find((action) => action.status !== "success");
  return {
    status: degraded ? degraded.status : "success",
    target: `${blocks.length} IoC(s)`,
    details: `${blocks.length} IoC(s) added to proxy blocklist`,
  };
}

function formatDetails(details) {
  if (!details || Object.keys(details).length === 0) {
    return "-";
  }
  if (details.reason) {
    return details.reason;
  }
  if (details.category) {
    const tags = details.tags ? ` | tags: ${details.tags.join(", ")}` : "";
    return `${details.category}${tags}`;
  }
  if (details.analysis_stats) {
    const stats = details.analysis_stats;
    return Object.entries(stats)
      .map(([key, value]) => `${key}: ${value}`)
      .join(", ");
  }
  if (details.result) {
    return details.result;
  }
  return JSON.stringify(details).slice(0, 160);
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function exportIncidentPdf(result) {
  const reportWindow = window.open(`/report-view/${encodeURIComponent(result.incident_id)}`, "_blank");
  if (!reportWindow) {
    alert("Please allow pop-ups for this site to export the PDF.");
  }
}
