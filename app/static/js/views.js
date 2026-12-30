/**
 * CyberGuard Multi-Agent AI — SPA View Renderers & Event Binders
 * All 6 Command-Center views with strict XSS escaping.
 */

import {
  escapeHtml,
  escapeAttr,
  normalizeList,
  formatTime,
  formatDateTime,
  formatPct,
  shortId,
  icon,
  severityBadge,
  domainBadge,
  verdictBadge,
  statusBadge,
  provenanceBadge,
  renderRiskGauge,
  renderSeverityBars,
  renderMistakeBars,
  emptyState,
  loadingState,
  showToast,
  showConfirmModal,
  copyToClipboard,
} from "./components.js";

const PIPELINE_STAGES = [
  { id: "scope", label: "ScopeGuard", match: ["scope", "scopeguard", "policy", "gate"] },
  { id: "os", label: "OS", match: ["os", "osagent", "os_agent"] },
  { id: "network", label: "Network", match: ["network", "networkagent", "network_agent", "net"] },
  { id: "app", label: "AppSec", match: ["app", "appsec", "appsecagent", "app_agent", "code"] },
  { id: "webapp", label: "Web", match: ["web", "webapp", "webappsec", "webappsecagent", "web_agent"] },
  { id: "validator", label: "Validator", match: ["validator", "safevalidator", "validator_agent"] },
  { id: "reporter", label: "Reporter", match: ["reporter", "reporteragent", "reporter_agent"] },
  { id: "critic", label: "Critic", match: ["critic", "criticagent", "critic_agent", "learning"] },
];

const AGENT_ROSTER = [
  { name: "OsAgent", domain: "os", role: "Local OS posture, sockets, permissions & env hygiene", tier: "TIER_0" },
  { name: "NetworkAgent", domain: "network", role: "Wildcard/risky ports, firewall rules, DNS/SSRF & logs", tier: "TIER_0/2" },
  { name: "AppSecAgent", domain: "app", role: "Static AST/pattern scan, redacted secrets & lockfiles", tier: "TIER_0" },
  { name: "WebAppSecAgent", domain: "webapp", role: "Security headers, CORS/cookies, TLS expiry & chain", tier: "TIER_0/2" },
  { name: "SafeValidator", domain: "verify", role: "Non-destructive re-check (confirmed / blocked / FP)", tier: "TIER_0" },
  { name: "ReporterAgent", domain: "report", role: "Risk scoring, dedup, exec summary & draft remediation", tier: "TIER_0" },
  { name: "CriticAgent", domain: "learn", role: "8-code mistake taxonomy, quarantine & bounded rules", tier: "TIER_0" },
];

function computeRiskScore(findings) {
  if (!findings.length) return 0;
  const weights = { CRITICAL: 28, HIGH: 16, MEDIUM: 8, LOW: 3, INFO: 0 };
  let total = 0;
  for (const f of findings) {
    const v = String(f.verdict || f.validation_verdict || "").toLowerCase();
    if (v === "false_positive" || v === "accepted_risk") continue;
    const sev = String(f.severity || "INFO").toUpperCase();
    total += weights[sev] || 0;
  }
  return Math.min(100, total);
}

function countBySeverity(findings) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const f of findings) {
    const v = String(f.verdict || f.validation_verdict || "").toLowerCase();
    if (v === "false_positive") continue;
    const sev = String(f.severity || "INFO").toUpperCase();
    counts[sev] = (counts[sev] || 0) + 1;
  }
  return counts;
}

function renderHitlCard(req, compact = false) {
  const id = req.request_id || req.id || "";
  const host = req.host || req.target || req.url || "—";
  const method = req.method || "GET";
  const riskTier = req.risk_tier || "TIER_2_PASSIVE";
  const ttl = req.ttl_sec ?? req.ttl_seconds ?? req.ttl ?? "60";
  const maxReq = req.max_requests ?? req.budget ?? "1";
  const reason = req.reason || req.purpose || "Machine-derived external egress authorization request";

  return `
    <div class="hitl-card" data-hitl-card="${escapeAttr(id)}">
      <div class="hitl-header">
        <h4 class="hitl-title">${icon("shield", 16)} HITL Approval Required</h4>
        <span class="badge badge-warn">${escapeHtml(riskTier)}</span>
      </div>
      <div class="hitl-meta">
        <div>
          <div class="hitl-meta-label">Host / Destination</div>
          <div class="hitl-meta-val">${escapeHtml(host)}</div>
        </div>
        <div>
          <div class="hitl-meta-label">Method</div>
          <div class="hitl-meta-val">${escapeHtml(method)}</div>
        </div>
        <div>
          <div class="hitl-meta-label">Token TTL</div>
          <div class="hitl-meta-val">${escapeHtml(String(ttl))}s</div>
        </div>
        <div>
          <div class="hitl-meta-label">Max Requests</div>
          <div class="hitl-meta-val">${escapeHtml(String(maxReq))}</div>
        </div>
      </div>
      ${compact ? "" : `<p class="text-sm text-muted" style="margin:0 0 12px;">${escapeHtml(reason)} · Request ID: <span class="hash-snippet">${escapeHtml(id)}</span></p>`}
      <div class="flex-row">
        <button type="button" class="btn btn-success btn-sm" data-hitl-action="approve" data-request-id="${escapeAttr(id)}">
          ${icon("check", 14)} Approve Capability
        </button>
        <button type="button" class="btn btn-danger btn-sm" data-hitl-action="deny" data-request-id="${escapeAttr(id)}">
          ${icon("x", 14)} Deny
        </button>
      </div>
    </div>`;
}

/* ==========================================================================
   1. COMMAND CENTER (OVERVIEW)
   ========================================================================== */
export function renderOverview(state) {
  const health = state.health || {};
  const scans = state.scans || [];
  const findings = state.findings || [];
  const learning = state.learningSummary || {};
  const approvals = state.pendingApprovals || [];
  const caps = health.capabilities || {};

  const openFindings = findings.filter((f) => {
    const v = String(f.verdict || f.validation_verdict || "").toLowerCase();
    return v !== "false_positive" && v !== "accepted_risk";
  });
  const sevCounts = countBySeverity(findings);
  const latestScanRisk = scans[0] && typeof scans[0].risk_score === "number"
    ? scans[0].risk_score
    : computeRiskScore(findings);

  const ollamaOk = Boolean(health.ollama_available);
  const dbOk = health.db_ok !== false && Boolean(health.status);
  const manifestOk = health.prompt_manifest_ok !== false && Boolean(health.status);
  const provider = health.active_provider || "offline";

  const capList = ["nmap", "openssl", "cryptography", "dnspython"];

  return `
    <!-- Status Banner -->
    <section class="status-banner" aria-label="System posture and capabilities">
      <div class="banner-group">
        <span class="banner-label">Runtime</span>
        <span class="pill pill-offline">${icon("shieldCheck", 13)} ${provider === "offline" ? "Offline-First" : escapeHtml(provider)}</span>
        <span class="pill ${ollamaOk ? "pill-ok" : "pill-muted"}">${icon("cpu", 13)} Ollama ${ollamaOk ? "Connected" : "Offline"}</span>
        <span class="pill ${dbOk ? "pill-ok" : "pill-err"}">DB ${dbOk ? "OK" : "Unavailable"}</span>
        <span class="pill ${manifestOk ? "pill-ok" : "pill-warn"}">Prompt Manifest ${manifestOk ? "Verified" : "Unverified"}</span>
      </div>
      <div class="banner-group">
        <span class="banner-label">Capabilities</span>
        ${capList.map((c) => {
          const on = Boolean(caps[c]);
          return `<span class="badge ${on ? "badge-cap-on" : "badge-cap-off"}" title="${escapeAttr(c)} ${on ? "available" : "not detected"}">${escapeHtml(c)}: ${on ? "ON" : "OFF"}</span>`;
        }).join("")}
      </div>
    </section>

    <!-- KPI Row -->
    <section class="kpi-grid" aria-label="Key security metrics">
      <div class="kpi-card">
        <div class="kpi-label"><span>Overall Risk Posture</span></div>
        ${renderRiskGauge(latestScanRisk, 92)}
      </div>

      <div class="kpi-card">
        <div class="kpi-label"><span>Total Scans</span>${icon("radar", 15)}</div>
        <div class="kpi-value">${scans.length}</div>
        <div class="kpi-sub">Active rules: <strong class="mono">${escapeHtml(String(health.rules_count ?? "—"))}</strong></div>
        <div class="mt-12">
          <button type="button" class="btn btn-primary btn-sm" data-nav="scan">${icon("play", 13)} Launch Defensive Scan</button>
        </div>
      </div>

      <div class="kpi-card">
        <div class="kpi-label"><span>Self-Learning Memory</span>${icon("brain", 15)}</div>
        <div class="kpi-value">${escapeHtml(String(learning.total_episodes ?? health.episodes_count ?? 0))}</div>
        <div class="kpi-sub">Precision est.: <strong class="mono text-emerald">${escapeHtml(formatPct(learning.precision_estimate, 0))}</strong></div>
        <div class="kpi-sub">Mistakes logged: <strong class="mono">${escapeHtml(String(learning.total_mistakes ?? 0))}</strong></div>
      </div>

      <div class="kpi-card">
        <div class="kpi-label"><span>Governance Queues</span>${icon("lock", 15)}</div>
        <div class="flex-row" style="margin-top:4px;">
          <button type="button" class="badge ${(learning.pending_quarantine || 0) > 0 ? "badge-warn" : "badge-ok"}" style="cursor:pointer; font-size:12px; padding:6px 10px;" data-nav="learning">
            Quarantine: ${escapeHtml(String(learning.pending_quarantine ?? 0))}
          </button>
          <button type="button" class="badge ${approvals.length > 0 ? "badge-critical" : "badge-ok"}" style="cursor:pointer; font-size:12px; padding:6px 10px;" data-nav="security">
            HITL Approvals: ${approvals.length}
          </button>
        </div>
        <div class="kpi-sub" style="margin-top:8px;">Open findings: <strong class="mono">${openFindings.length}</strong></div>
      </div>
    </section>

    <!-- Open Findings Breakdown + Quick Start -->
    <section class="two-col">
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">${icon("alert", 16)} Open Findings by Severity</h2>
            <div class="card-subtitle">Excludes analyst-dismissed false positives</div>
          </div>
          <button type="button" class="btn btn-ghost btn-sm" data-nav="findings">View All (${findings.length})</button>
        </div>
        <div class="card-body">
          ${renderSeverityBars(sevCounts)}
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">${icon("shieldCheck", 16)} Quick Launch</h2>
            <div class="card-subtitle">Strictly defensive, local-first evaluation</div>
          </div>
        </div>
        <div class="card-body stack" style="gap:12px;">
          <div class="callout">
            ${icon("info", 16)}
            <div>Default scans execute in <strong>TIER_0_OFFLINE</strong> mode with zero outbound egress and no API key required. Enable passive external checks only when explicitly authorized.</div>
          </div>
          <div class="flex-row">
            <button type="button" class="btn btn-primary" data-nav="scan">${icon("play", 15)} New Full-Stack Scan</button>
            <button type="button" class="btn btn-ghost" data-nav="learning">${icon("brain", 15)} Inspect Learning</button>
            <button type="button" class="btn btn-ghost" data-nav="security">${icon("lock", 15)} Verify Audit Chain</button>
          </div>
        </div>
      </div>
    </section>

    <!-- Recent Scans Table -->
    <section class="card mb-16">
      <div class="card-header">
        <div>
          <h2 class="card-title">${icon("activity", 16)} Recent Scans</h2>
          <div class="card-subtitle">Select any scan to inspect live/recorded trace and export reports</div>
        </div>
      </div>
      <div class="table-wrap">
        ${scans.length ? `
          <table class="data-table">
            <thead>
              <tr>
                <th>Run ID</th>
                <th>Target</th>
                <th>Mode</th>
                <th>Domains</th>
                <th>Status</th>
                <th>Findings</th>
                <th>Risk</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              ${scans.slice(0, 10).map((s) => {
                const rid = s.run_id || s.id || "";
                const doms = Array.isArray(s.domains) ? s.domains : [];
                const fCount = s.findings_count ?? (Array.isArray(s.findings) ? s.findings.length : "—");
                return `
                  <tr class="clickable" data-open-scan="${escapeAttr(rid)}">
                    <td><span class="hash-snippet">${escapeHtml(shortId(rid, 12))}</span></td>
                    <td class="mono" style="color:var(--text-primary);">${escapeHtml(s.target || "127.0.0.1")}</td>
                    <td><span class="badge badge-info">${escapeHtml(s.mode || "local")}</span></td>
                    <td><div class="flex-row" style="gap:4px;">${doms.map(domainBadge).join("") || "—"}</div></td>
                    <td>${statusBadge(s.status)}</td>
                    <td class="mono">${escapeHtml(String(fCount))}</td>
                    <td class="mono">${escapeHtml(String(s.risk_score ?? "—"))}</td>
                    <td class="text-sm text-muted">${escapeHtml(formatDateTime(s.created_at))}</td>
                  </tr>`;
              }).join("")}
            </tbody>
          </table>
        ` : emptyState("radar", "No scans recorded yet", "Launch your first offline defensive scan to analyze OS, Network, AppSec, and Web AppSec posture.", `<button type="button" class="btn btn-primary btn-sm" data-nav="scan">${icon("play", 13)} Start First Scan</button>`)}
      </div>
    </section>

    <!-- Multi-Agent Roster -->
    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">${icon("layers", 16)} Active Multi-Agent Roster</h2>
          <div class="card-subtitle">7 specialized defensive agents coordinated by CyberOrchestrator</div>
        </div>
        <span class="badge badge-ok">7 Ready</span>
      </div>
      <div class="card-body">
        <div class="roster-grid">
          ${AGENT_ROSTER.map((a) => `
            <div class="agent-tile">
              <div class="agent-tile-head">
                <span class="agent-tile-name">${escapeHtml(a.name)}</span>
                <span class="badge badge-cyan">${escapeHtml(a.tier)}</span>
              </div>
              <div class="agent-tile-role">${escapeHtml(a.role)}</div>
            </div>
          `).join("")}
        </div>
      </div>
    </section>`;
}

export function bindOverview(root, ctx) {
  root.querySelectorAll("[data-nav]").forEach((el) => {
    el.addEventListener("click", () => ctx.navigate(el.getAttribute("data-nav")));
  });
  root.querySelectorAll("[data-open-scan]").forEach((row) => {
    row.addEventListener("click", () => {
      const rid = row.getAttribute("data-open-scan");
      if (rid) ctx.openScanTrace(rid);
    });
  });
}

/* ==========================================================================
   2. NEW SCAN & LIVE TRACE
   ========================================================================== */
function getStageStatus(stage, activeScan) {
  const events = activeScan?.events || [];
  const scanStatus = String(activeScan?.status || "").toUpperCase();
  let state = "pending";

  for (const evt of events) {
    const rawAgent = String(evt.agent || evt.stage || evt.payload?.agent || evt.payload?.stage || "").toLowerCase().replace(/[\s_-]+/g, "");
    const matched = stage.match.some((m) => rawAgent.includes(m.replace(/[\s_-]+/g, "")));
    if (!matched) continue;
    const type = String(evt.event || evt.type || "").toLowerCase();
    if (type === "error") state = "error";
    else if (type === "stage_complete" || type === "complete") state = "done";
    else if (type === "stage_start" && state !== "done") state = "active";
    else if (state === "pending") state = "active";
  }

  if (scanStatus === "COMPLETED" && state === "active") state = "done";
  return state;
}

export function renderScanView(state) {
  const draft = state.scanForm;
  const active = state.activeScan;
  const events = active?.events || [];
  const isRunning = active && ["QUEUED", "RUNNING", "AWAITING_HITL"].includes(String(active.status || "").toUpperCase());
  const scanHitl = (state.pendingApprovals || []).filter((a) => !active?.run_id || !a.run_id || a.run_id === active.run_id);

  return `
    <!-- Scan Launcher Form -->
    <section class="card mb-16">
      <div class="card-header">
        <div>
          <h2 class="card-title">${icon("radar", 16)} Scan Launcher</h2>
          <div class="card-subtitle">Configure a defensive multi-agent scan with explicit scope guardrails</div>
        </div>
        <span class="pill ${draft.mode === "local" ? "pill-offline" : "pill-warn"}">
          ${draft.mode === "local" ? "TIER_0_OFFLINE (No Egress)" : "TIER_2_PASSIVE (Authorized)"}
        </span>
      </div>
      <form id="scan-launch-form" class="card-body">
        <div class="form-grid">
          <div class="form-field">
            <label class="form-label" for="scan-target">Target Host / URL / Label</label>
            <input id="scan-target" name="target" type="text" class="input mono" value="${escapeAttr(draft.target)}" placeholder="127.0.0.1" required>
            <span class="form-hint">Local default: <code>127.0.0.1</code></span>
          </div>

          <div class="form-field">
            <label class="form-label" for="scan-mode">Execution Mode</label>
            <select id="scan-mode" name="mode" class="select">
              <option value="local" ${draft.mode === "local" ? "selected" : ""}>local (Offline-First · TIER_0_OFFLINE)</option>
              <option value="authorized_passive" ${draft.mode === "authorized_passive" ? "selected" : ""}>authorized_passive (Tier 2 Passive)</option>
            </select>
            <span class="form-hint">External egress always passes ScopeGuard &amp; SSRF checks.</span>
          </div>

          <div class="form-field full">
            <span class="form-label">Security Domains</span>
            <div class="checkbox-grid">
              ${[
                { id: "os", label: "OS Security" },
                { id: "network", label: "Network Security" },
                { id: "app", label: "AppSec (Code/Deps)" },
                { id: "webapp", label: "Web AppSec" },
              ].map((d) => `
                <label class="domain-chip">
                  <input type="checkbox" name="domains" value="${d.id}" ${draft.domains.includes(d.id) ? "checked" : ""}>
                  <span>${escapeHtml(d.label)}</span>
                </label>
              `).join("")}
            </div>
          </div>

          <div class="form-field">
            <label class="form-label" for="scan-target-path">Target Folder Path <span class="text-muted">(optional, AppSec)</span></label>
            <input id="scan-target-path" name="target_path" type="text" class="input mono" value="${escapeAttr(draft.target_path)}" placeholder="/path/to/local/project">
          </div>

          <div class="form-field">
            <label class="form-label" for="scan-llm-model">LLM Provider / Model</label>
            <select id="scan-llm-model" name="llm_model" class="select">
              <option value="offline" ${draft.llm_model === "offline" ? "selected" : ""}>offline (Deterministic Heuristic Default)</option>
              <option value="ollama" ${draft.llm_model === "ollama" ? "selected" : ""}>ollama (Local Loopback)</option>
              <option value="openai_compat" ${draft.llm_model === "openai_compat" ? "selected" : ""}>openai_compat (Opt-in)</option>
            </select>
          </div>

          <div class="form-field">
            <label class="form-label" for="scan-max-steps">Max Orchestrator Steps</label>
            <div class="range-row">
              <input id="scan-max-steps" name="max_steps" type="range" min="4" max="32" step="1" value="${escapeAttr(String(draft.max_steps))}">
              <span id="scan-max-steps-val" class="range-val">${escapeHtml(String(draft.max_steps))}</span>
            </div>
          </div>

          <div class="form-field">
            <span class="form-label">Threat Intelligence</span>
            <label class="toggle-row">
              <span class="text-sm">Allow Threat Intel <span class="text-muted">(requires HITL approval)</span></span>
              <input id="scan-allow-intel" name="allow_intel" type="checkbox" ${draft.allow_intel ? "checked" : ""}>
            </label>
          </div>

          <!-- Collapsible Offline Paste Panels -->
          <div class="form-field full stack" style="gap:8px;">
            <details class="panel-collapse" ${draft.config_text ? "open" : ""}>
              <summary><span>Paste Config / Firewall Text (optional offline analysis)</span><span>${icon("chevronDown", 14)}</span></summary>
              <div class="panel-collapse-body">
                <textarea id="scan-config-text" name="config_text" class="textarea" placeholder="# e.g. ufw status, sshd_config, nginx.conf snippets...">${escapeHtml(draft.config_text)}</textarea>
              </div>
            </details>

            <details class="panel-collapse" ${draft.log_text ? "open" : ""}>
              <summary><span>Paste Log Metadata Text (optional offline analysis)</span><span>${icon("chevronDown", 14)}</span></summary>
              <div class="panel-collapse-body">
                <textarea id="scan-log-text" name="log_text" class="textarea" placeholder="# e.g. sanitized auth/proxy/firewall metadata lines...">${escapeHtml(draft.log_text)}</textarea>
              </div>
            </details>

            <details class="panel-collapse" ${draft.headers_text ? "open" : ""}>
              <summary><span>Paste Raw HTTP Response Headers Text (optional Web AppSec audit)</span><span>${icon("chevronDown", 14)}</span></summary>
              <div class="panel-collapse-body">
                <textarea id="scan-headers-text" name="headers_text" class="textarea" placeholder="HTTP/1.1 200 OK&#10;Server: nginx&#10;Access-Control-Allow-Origin: *">${escapeHtml(draft.headers_text)}</textarea>
              </div>
            </details>
          </div>
        </div>

        <div class="flex-between mt-16">
          <div class="text-sm text-muted">Untrusted pasted content is automatically isolated via CaMeL nonce XML spotlighting.</div>
          <div class="flex-row">
            <button type="button" id="scan-reset-btn" class="btn btn-ghost btn-sm">Reset Form</button>
            <button type="submit" id="scan-submit-btn" class="btn btn-primary" ${isRunning ? "disabled" : ""}>
              ${icon("play", 15)} ${isRunning ? "Scan Running…" : "Launch Scan"}
            </button>
          </div>
        </div>
      </form>
    </section>

    <!-- Live Trace Section -->
    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">${icon("activity", 16)} Multi-Agent Pipeline Trace</h2>
          <div class="card-subtitle">
            ${active?.run_id
              ? `Run <span class="hash-snippet">${escapeHtml(active.run_id)}</span> · ${escapeHtml(active.target || "127.0.0.1")} · Stream: ${escapeHtml(active.streamMode || "idle")}`
              : "Launch a scan or select a recent run from Command Center to inspect events"}
          </div>
        </div>
        <div class="flex-row">
          ${active?.run_id ? statusBadge(active.status) : ""}
          ${isRunning ? `<button type="button" id="scan-abort-btn" class="btn btn-danger btn-sm">${icon("stop", 13)} Abort Scan</button>` : ""}
          ${active?.run_id ? `
            <button type="button" class="btn btn-ghost btn-sm" data-export-format="json">${icon("download", 13)} Export JSON</button>
            <button type="button" class="btn btn-ghost btn-sm" data-export-format="markdown">${icon("download", 13)} Export MD</button>
          ` : ""}
        </div>
      </div>

      <div class="card-body">
        <!-- Stage Stepper -->
        <div class="stepper" aria-label="Multi-agent execution pipeline stages">
          ${PIPELINE_STAGES.map((st, idx) => {
            const status = active ? getStageStatus(st, active) : "pending";
            return `
              <div class="step-node ${status}">
                <div class="step-node-num">${status === "done" ? icon("check", 12) : idx + 1}</div>
                <div class="step-node-label">${escapeHtml(st.label)}</div>
              </div>`;
          }).join("")}
        </div>

        <!-- Inline HITL Approval Cards -->
        ${scanHitl.length ? `<div class="stack mb-16" style="gap:10px;">${scanHitl.map((r) => renderHitlCard(r)).join("")}</div>` : ""}

        <!-- Streaming Event Timeline -->
        <div id="trace-timeline" class="timeline" role="log" aria-live="polite" aria-label="Agent event timeline">
          ${events.length ? events.map((ev) => {
            const type = String(ev.event || ev.type || "info").toLowerCase();
            const ts = formatTime(ev.timestamp || ev.created_at || new Date().toISOString());
            const agent = ev.agent || ev.stage || ev.payload?.agent || ev.payload?.stage || "orchestrator";
            const msg = ev.message || ev.summary || ev.payload?.message || ev.payload?.title || JSON.stringify(ev.payload || ev);
            return `
              <div class="timeline-event evt-${escapeAttr(type)}">
                <span class="evt-time">${escapeHtml(ts)}</span>
                <span class="evt-agent">${escapeHtml(agent)}</span>
                <span class="evt-msg">${escapeHtml(msg)}</span>
                <span class="badge badge-info">${escapeHtml(type)}</span>
              </div>`;
          }).join("") : `<div class="text-muted text-sm" style="padding:18px; text-align:center;">No trace events yet. Start a scan to stream real-time telemetry.</div>`}
        </div>

        <!-- Result Summary -->
        ${active?.summary || (active?.findings && active.findings.length) ? `
          <div class="card mt-16" style="background:var(--bg-void);">
            <div class="card-header">
              <h3 class="card-title">${icon("fileText", 15)} Scan Result Summary</h3>
              <button type="button" class="btn btn-primary btn-sm" id="view-scan-findings-btn">
                Inspect Findings (${escapeHtml(String(active.findings?.length ?? 0))})
              </button>
            </div>
            <div class="card-body">
              <div class="two-col" style="margin-bottom:0;">
                <div>
                  <p style="margin:0 0 10px; color:var(--text-primary);">${escapeHtml(typeof active.summary === "string" ? active.summary : (active.summary?.executive_summary || "Defensive scan completed."))}</p>
                  <div class="flex-row">
                    <span class="badge badge-cyan">Risk Score: ${escapeHtml(String(active.risk_score ?? computeRiskScore(active.findings || [])))}</span>
                    <span class="badge badge-info">Findings: ${escapeHtml(String(active.findings?.length ?? 0))}</span>
                    <span class="badge badge-ok">Remediations: ${escapeHtml(String(active.remediation_plans?.length ?? 0))}</span>
                  </div>
                </div>
                <div>${renderSeverityBars(countBySeverity(active.findings || []))}</div>
              </div>
            </div>
          </div>
        ` : ""}
      </div>
    </section>`;
}

export function bindScanView(root, state, ctx) {
  const form = root.querySelector("#scan-launch-form");
  const maxSteps = root.querySelector("#scan-max-steps");
  const maxStepsVal = root.querySelector("#scan-max-steps-val");

  if (maxSteps && maxStepsVal) {
    maxSteps.addEventListener("input", () => {
      maxStepsVal.textContent = maxSteps.value;
      state.scanForm.max_steps = Number(maxSteps.value);
    });
  }

  const modeSelect = root.querySelector("#scan-mode");
  if (modeSelect) {
    modeSelect.addEventListener("change", () => {
      state.scanForm.mode = modeSelect.value;
      ctx.renderCurrentView();
    });
  }

  root.querySelector("#scan-reset-btn")?.addEventListener("click", () => {
    state.scanForm = {
      target: "127.0.0.1",
      mode: "local",
      domains: ["os", "network", "app", "webapp"],
      target_path: "",
      config_text: "",
      log_text: "",
      headers_text: "",
      allow_intel: false,
      llm_model: "offline",
      max_steps: 12,
    };
    ctx.renderCurrentView();
  });

  if (form) {
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(form);
      const domains = fd.getAll("domains").map(String);
      if (!domains.length) {
        showToast("Select at least one security domain.", "warn", "Validation");
        return;
      }
      const payload = {
        target: String(fd.get("target") || "127.0.0.1").trim() || "127.0.0.1",
        mode: String(fd.get("mode") || "local"),
        domains,
        target_path: String(fd.get("target_path") || "").trim() || undefined,
        config_text: String(fd.get("config_text") || "").trim() || undefined,
        log_text: String(fd.get("log_text") || "").trim() || undefined,
        headers_text: String(fd.get("headers_text") || "").trim() || undefined,
        allow_intel: Boolean(root.querySelector("#scan-allow-intel")?.checked),
        llm_model: String(fd.get("llm_model") || "offline"),
        max_steps: Number(fd.get("max_steps") || 12),
      };
      state.scanForm = {
        ...payload,
        target_path: payload.target_path || "",
        config_text: payload.config_text || "",
        log_text: payload.log_text || "",
        headers_text: payload.headers_text || "",
      };
      await ctx.launchScan(payload);
    });
  }

  root.querySelector("#scan-abort-btn")?.addEventListener("click", async () => {
    const ok = await showConfirmModal({
      title: "Abort Running Scan?",
      message: "This sends an emergency abort signal to CyberOrchestrator and halts remaining stages.",
      confirmText: "Abort Scan",
      danger: true,
    });
    if (ok.confirmed) await ctx.abortActiveScan();
  });

  root.querySelectorAll("[data-export-format]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const format = btn.getAttribute("data-export-format");
      await ctx.exportActiveScan(format);
    });
  });

  root.querySelector("#view-scan-findings-btn")?.addEventListener("click", () => {
    if (state.activeScan?.run_id) {
      state.findingFilters.scan_id = state.activeScan.run_id;
    }
    ctx.navigate("findings");
  });

  root.querySelectorAll("[data-hitl-action]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const requestId = btn.getAttribute("data-request-id");
      const decision = btn.getAttribute("data-hitl-action");
      await ctx.decideApproval(requestId, decision);
    });
  });

  const tl = root.querySelector("#trace-timeline");
  if (tl) tl.scrollTop = tl.scrollHeight;
}

/* ==========================================================================
   3. FINDINGS & REMEDIATION
   ========================================================================== */
export function renderFindingsView(state) {
  const filters = state.findingFilters;
  const scans = state.scans || [];
  const findings = state.findings || [];

  return `
    <section class="card mb-16">
      <div class="card-body-tight">
        <div class="filter-bar" role="search" aria-label="Filter security findings">
          <input id="ff-q" type="search" class="input" placeholder="Search title, rule ID, evidence…" value="${escapeAttr(filters.q)}">
          <select id="ff-scan" class="select" aria-label="Filter by scan">
            <option value="">All Scans</option>
            ${scans.map((s) => {
              const rid = s.run_id || s.id || "";
              return `<option value="${escapeAttr(rid)}" ${filters.scan_id === rid ? "selected" : ""}>${escapeHtml(shortId(rid, 10))} (${escapeHtml(s.target || "local")})</option>`;
            }).join("")}
          </select>
          <select id="ff-domain" class="select" aria-label="Filter by domain">
            <option value="">All Domains</option>
            ${["os", "network", "app", "webapp"].map((d) => `<option value="${d}" ${filters.domain === d ? "selected" : ""}>${d.toUpperCase()}</option>`).join("")}
          </select>
          <select id="ff-severity" class="select" aria-label="Filter by severity">
            <option value="">All Severities</option>
            ${["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map((s) => `<option value="${s}" ${filters.severity === s ? "selected" : ""}>${s}</option>`).join("")}
          </select>
          <select id="ff-verdict" class="select" aria-label="Filter by validation verdict">
            <option value="">All Verdicts</option>
            ${["pending", "confirmed", "false_positive", "inconclusive_blocked", "unverified_offline", "accepted_risk"].map((v) => `<option value="${v}" ${filters.verdict === v ? "selected" : ""}>${v}</option>`).join("")}
          </select>
          <button type="button" id="ff-clear" class="btn btn-ghost btn-sm">Clear</button>
        </div>
        <div class="flex-between text-sm text-muted">
          <span>Showing <strong class="mono" style="color:var(--text-primary);">${findings.length}</strong> finding(s)</span>
          <span>Click any finding card to inspect evidence, draft remediation, and submit feedback</span>
        </div>
      </div>
    </section>

    <section aria-label="Security findings list">
      ${findings.length ? findings.map((f) => {
        const fid = f.finding_id || f.id || "";
        const expanded = state.expandedFindings.has(fid);
        const sev = String(f.severity || "INFO").toUpperCase();
        const conf = f.confidence !== undefined ? formatPct(f.confidence, 0) : "—";
        const evidence = f.evidence || f.evidence_snippet || f.details || "No evidence snippet recorded.";
        const rem = f.remediation || f.remediation_plan || null;
        const remText = typeof rem === "string" ? rem : (rem?.recommendation || rem?.summary || f.recommendation || "");
        const remSnippet = typeof rem === "object" && rem ? (rem.snippet || rem.config_snippet || rem.patch || "") : "";
        const verifySteps = typeof rem === "object" && rem ? (rem.verification || rem.verify_steps || "") : "";
        const rollbackSteps = typeof rem === "object" && rem ? (rem.rollback || rem.rollback_steps || "") : "";

        return `
          <article class="finding-card sev-${escapeAttr(sev)}" data-finding-id="${escapeAttr(fid)}">
            <button type="button" class="finding-head" data-toggle-finding="${escapeAttr(fid)}" aria-expanded="${expanded ? "true" : "false"}">
              <div class="finding-head-left">
                <div class="finding-title">${escapeHtml(f.title || f.rule_id || "Security Finding")}</div>
                <div class="finding-tags">
                  ${severityBadge(sev)}
                  ${domainBadge(f.domain)}
                  <span class="hash-snippet">${escapeHtml(f.rule_id || "RULE")}</span>
                  <span class="badge badge-info">Conf: ${escapeHtml(conf)}</span>
                  ${provenanceBadge(f.provenance || f.provenance_tag)}
                  ${verdictBadge(f.verdict || f.validation_verdict)}
                </div>
              </div>
              <div class="finding-head-right">
                <span class="text-muted text-sm mono hide-xs">${escapeHtml(f.target || "")}</span>
                <span style="transform:rotate(${expanded ? "180deg" : "0deg"}); transition:transform 160ms ease;">${icon("chevronDown", 16)}</span>
              </div>
            </button>

            ${expanded ? `
              <div class="finding-detail">
                ${f.description ? `<p class="text-sm" style="margin:12px 0 8px; color:var(--text-secondary);">${escapeHtml(f.description)}</p>` : ""}

                <div class="text-sm fw-700" style="margin-top:12px;">Evidence Snippet <span class="text-muted">(sanitized &amp; escaped)</span></div>
                <pre class="code-block"><code>${escapeHtml(typeof evidence === "string" ? evidence : JSON.stringify(evidence, null, 2))}</code></pre>

                <div class="remediation-box">
                  <div class="draft-notice">
                    ${icon("alert", 14)}
                    <span>Draft recommendation only — review before applying manually</span>
                  </div>
                  ${remText ? `<p class="text-sm" style="margin:0 0 8px; color:var(--text-primary);">${escapeHtml(remText)}</p>` : `<p class="text-sm text-muted" style="margin:0 0 8px;">Review host/service configuration manually and apply least-privilege hardening.</p>`}
                  ${remSnippet ? `
                    <div class="flex-between">
                      <span class="text-sm fw-700">Suggested Snippet</span>
                      <button type="button" class="btn btn-ghost btn-sm" data-copy-text="${escapeAttr(remSnippet)}">${icon("copy", 12)} Copy Snippet</button>
                    </div>
                    <pre class="code-block"><code>${escapeHtml(remSnippet)}</code></pre>
                  ` : ""}
                  ${verifySteps ? `<div class="text-sm" style="margin-top:8px;"><strong>Verification:</strong> ${escapeHtml(Array.isArray(verifySteps) ? verifySteps.join(" · ") : verifySteps)}</div>` : ""}
                  ${rollbackSteps ? `<div class="text-sm text-muted" style="margin-top:6px;"><strong>Rollback:</strong> ${escapeHtml(Array.isArray(rollbackSteps) ? rollbackSteps.join(" · ") : rollbackSteps)}</div>` : ""}
                </div>

                <div class="feedback-bar">
                  <input type="text" class="input" data-feedback-note="${escapeAttr(fid)}" placeholder="Optional analyst note for Self-Learning Engine…">
                  <button type="button" class="btn btn-danger btn-sm" data-feedback-btn="${escapeAttr(fid)}" data-verdict="confirmed">
                    ${icon("check", 13)} Confirm (True Positive)
                  </button>
                  <button type="button" class="btn btn-success btn-sm" data-feedback-btn="${escapeAttr(fid)}" data-verdict="false_positive">
                    ${icon("x", 13)} Mark False Positive
                  </button>
                  <button type="button" class="btn btn-warn btn-sm" data-feedback-btn="${escapeAttr(fid)}" data-verdict="accepted_risk">
                    Accept Risk
                  </button>
                </div>
              </div>
            ` : ""}
          </article>`;
      }).join("") : emptyState("shieldCheck", "No matching findings", "Try clearing filters or run a new defensive scan.")}
    </section>`;
}

export function bindFindingsView(root, state, ctx) {
  let searchTimer = null;
  const qInput = root.querySelector("#ff-q");
  qInput?.addEventListener("input", () => {
    state.findingFilters.q = qInput.value;
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => ctx.refreshFindings(), 280);
  });

  for (const [sel, key] of [
    ["#ff-scan", "scan_id"],
    ["#ff-domain", "domain"],
    ["#ff-severity", "severity"],
    ["#ff-verdict", "verdict"],
  ]) {
    root.querySelector(sel)?.addEventListener("change", (e) => {
      state.findingFilters[key] = e.target.value;
      ctx.refreshFindings();
    });
  }

  root.querySelector("#ff-clear")?.addEventListener("click", () => {
    state.findingFilters = { q: "", scan_id: "", domain: "", severity: "", verdict: "" };
    ctx.refreshFindings();
  });

  root.querySelectorAll("[data-toggle-finding]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const fid = btn.getAttribute("data-toggle-finding");
      if (state.expandedFindings.has(fid)) state.expandedFindings.delete(fid);
      else state.expandedFindings.add(fid);
      ctx.renderCurrentView();
    });
  });

  root.querySelectorAll("[data-copy-text]").forEach((btn) => {
    btn.addEventListener("click", () => {
      copyToClipboard(btn.getAttribute("data-copy-text") || "", "Remediation snippet");
    });
  });

  root.querySelectorAll("[data-feedback-btn]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const fid = btn.getAttribute("data-feedback-btn");
      const verdict = btn.getAttribute("data-verdict");
      const noteEl = root.querySelector(`[data-feedback-note="${CSS.escape(fid)}"]`);
      const note = noteEl ? noteEl.value.trim() : "";
      await ctx.submitFeedback(fid, verdict, note);
    });
  });
}

/* ==========================================================================
   4. SELF-LEARNING CONSOLE
   ========================================================================== */
export function renderLearningView(state) {
  const s = state.learningSummary || {};
  const tab = state.learningTab || "rules";
  const rules = state.rules || [];
  const episodes = state.episodes || [];
  const mistakes = state.mistakes || [];
  const lessons = state.lessons || [];
  const quarantine = state.quarantine || [];
  const replay = state.replayResult;

  return `
    <!-- KPI Strip -->
    <section class="kpi-grid-5">
      <div class="kpi-card">
        <div class="kpi-label">Total Episodes</div>
        <div class="kpi-value">${escapeHtml(String(s.total_episodes ?? 0))}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Mistakes Logged</div>
        <div class="kpi-value">${escapeHtml(String(s.total_mistakes ?? 0))}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Active Lessons</div>
        <div class="kpi-value">${escapeHtml(String(s.total_lessons ?? 0))}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Pending Quarantine</div>
        <div class="kpi-value ${Number(s.pending_quarantine) > 0 ? "text-warn" : ""}">${escapeHtml(String(s.pending_quarantine ?? 0))}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Avg Rule Confidence</div>
        <div class="kpi-value text-cyan">${escapeHtml(formatPct(s.avg_confidence, 0))}</div>
        <div class="kpi-sub">Regression cases: <strong class="mono">${escapeHtml(String(s.regression_cases ?? 0))}</strong></div>
      </div>
    </section>

    <section class="card mb-16">
      <div class="card-header">
        <h2 class="card-title">${icon("activity", 16)} 8-Code Mistake Taxonomy Breakdown</h2>
        <span class="badge badge-cyan">Precision est.: ${escapeHtml(formatPct(s.precision_estimate, 0))}</span>
      </div>
      <div class="card-body">
        ${renderMistakeBars(s.mistake_breakdown)}
      </div>
    </section>

    <!-- Sub-Tabs -->
    <div class="subtabs" role="tablist" aria-label="Self-learning sections">
      ${[
        { id: "rules", label: `Learned Rules (${rules.length})` },
        { id: "episodes", label: "Episodic Memory (FTS5)" },
        { id: "quarantine", label: `Quarantine Queue (${quarantine.length})` },
        { id: "mistakes", label: "Mistakes & Lessons" },
        { id: "replay", label: "Regression Replay" },
      ].map((t) => `
        <button type="button" role="tab" class="subtab ${tab === t.id ? "active" : ""}" aria-selected="${tab === t.id ? "true" : "false"}" data-learning-tab="${t.id}">
          ${escapeHtml(t.label)}
        </button>
      `).join("")}
    </div>

    ${tab === "rules" ? `
      <section class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Declarative Learned Rules</h2>
            <div class="card-subtitle">Closed 5-value match_type enum · Atomic writes · Monotonic HIGH/CRITICAL floor</div>
          </div>
          <span class="badge badge-info">Rules Version: ${escapeHtml(String(state.rulesVersion ?? "—"))}</span>
        </div>
        <div class="table-wrap">
          ${rules.length ? `
            <table class="data-table">
              <thead>
                <tr>
                  <th>Rule ID</th>
                  <th>Domain</th>
                  <th>Match Type</th>
                  <th>Severity</th>
                  <th>Confidence</th>
                  <th>Ver</th>
                  <th>Enabled</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                ${rules.map((r) => {
                  const rid = r.rule_id || r.id || "";
                  const enabled = r.enabled !== false;
                  const sev = String(r.severity || "LOW").toUpperCase();
                  return `
                    <tr>
                      <td><span class="hash-snippet">${escapeHtml(rid)}</span></td>
                      <td>${domainBadge(r.domain)}</td>
                      <td class="mono text-sm">${escapeHtml(r.match_type || "—")}</td>
                      <td>${severityBadge(sev)}</td>
                      <td class="mono">${escapeHtml(formatPct(r.confidence, 0))}</td>
                      <td class="mono">v${escapeHtml(String(r.version ?? 1))}</td>
                      <td>
                        <button type="button" class="btn btn-sm ${enabled ? "btn-success" : "btn-ghost"}" data-toggle-rule="${escapeAttr(rid)}" data-enabled="${enabled ? "true" : "false"}" data-severity="${escapeAttr(sev)}">
                          ${enabled ? "Enabled" : "Disabled"}
                        </button>
                      </td>
                      <td>
                        <button type="button" class="btn btn-ghost btn-sm" data-rollback-rule="${escapeAttr(rid)}">${icon("rotateCcw", 12)} Rollback</button>
                      </td>
                    </tr>`;
                }).join("")}
              </tbody>
            </table>
          ` : emptyState("brain", "No learned rules yet", "Rules will appear here after the engine initializes or promotes approved proposals.")}
        </div>
      </section>
    ` : ""}

    ${tab === "episodes" ? `
      <section class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Episodic Memory (SQLite FTS5)</h2>
            <div class="card-subtitle">Exact-token search preserving CVE IDs, IPs, ports, and rule IDs</div>
          </div>
          <form id="episodes-search-form" class="flex-row" style="min-width:260px;">
            <input id="episodes-q" type="search" class="input" placeholder="Search e.g. CVE-2024, 0.0.0.0, HSTS…" value="${escapeAttr(state.episodeQuery)}">
            <button type="submit" class="btn btn-primary btn-sm">${icon("search", 13)} Search</button>
          </form>
        </div>
        <div class="table-wrap">
          ${episodes.length ? `
            <table class="data-table">
              <thead>
                <tr>
                  <th>Episode / Run</th>
                  <th>Target</th>
                  <th>Summary</th>
                  <th>Provenance</th>
                  <th>Timestamp</th>
                </tr>
              </thead>
              <tbody>
                ${episodes.map((ep) => `
                  <tr>
                    <td><span class="hash-snippet">${escapeHtml(shortId(ep.episode_id || ep.run_id || ep.id, 12))}</span></td>
                    <td class="mono">${escapeHtml(ep.target || "—")}</td>
                    <td class="wrap-break">${escapeHtml(ep.summary || ep.lesson || ep.content || "—")}</td>
                    <td>${provenanceBadge(ep.provenance || ep.provenance_tag)}</td>
                    <td class="text-sm text-muted">${escapeHtml(formatDateTime(ep.created_at || ep.timestamp))}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          ` : emptyState("search", "No episodes found", state.episodeQuery ? `No FTS5 matches for "${state.episodeQuery}".` : "Run a scan to record episodic memory entries.")}
        </div>
      </section>
    ` : ""}

    ${tab === "quarantine" ? `
      <section class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Anti-Poisoning Quarantine Queue</h2>
            <div class="card-subtitle">Proposals derived from UNTRUSTED_EXTERNAL runs require human approval</div>
          </div>
        </div>
        <div class="card-body">
          ${quarantine.length ? `<div class="stack" style="gap:12px;">
            ${quarantine.map((item) => {
              const id = item.item_id || item.id || "";
              return `
                <div class="card" style="background:var(--bg-void); border-color:rgba(251,191,36,0.35);">
                  <div class="card-body">
                    <div class="flex-between mb-16" style="margin-bottom:8px;">
                      <div class="flex-row">
                        <span class="hash-snippet">${escapeHtml(shortId(id, 14))}</span>
                        ${provenanceBadge(item.provenance || "UNTRUSTED_EXTERNAL")}
                        <span class="badge badge-warn">${escapeHtml(item.proposal_type || item.type || "rule_proposal")}</span>
                      </div>
                      <span class="text-sm text-muted">${escapeHtml(formatDateTime(item.created_at))}</span>
                    </div>
                    <pre class="code-block"><code>${escapeHtml(typeof item.payload === "string" ? item.payload : JSON.stringify(item.payload || item, null, 2))}</code></pre>
                    <div class="flex-row mt-12">
                      <button type="button" class="btn btn-success btn-sm" data-quarantine-decision="approve" data-item-id="${escapeAttr(id)}">${icon("check", 13)} Approve</button>
                      <button type="button" class="btn btn-danger btn-sm" data-quarantine-decision="reject" data-item-id="${escapeAttr(id)}">${icon("x", 13)} Reject</button>
                    </div>
                  </div>
                </div>`;
            }).join("")}
          </div>` : emptyState("shieldCheck", "Quarantine queue is clean", "No untrusted-external learning proposals are awaiting review.")}
        </div>
      </section>
    ` : ""}

    ${tab === "mistakes" ? `
      <div class="two-col-even">
        <section class="card">
          <div class="card-header"><h2 class="card-title">Recent Mistakes (mistakes.jsonl)</h2></div>
          <div class="card-body">
            ${mistakes.length ? `<div class="stack" style="gap:9px;">
              ${mistakes.map((m) => `
                <div class="agent-tile">
                  <div class="flex-between">
                    <span class="badge badge-warn">${escapeHtml(m.mistake_code || m.code || "UNKNOWN")}</span>
                    <span class="text-sm text-muted">${escapeHtml(formatDateTime(m.timestamp || m.created_at))}</span>
                  </div>
                  <div class="text-sm wrap-break" style="color:var(--text-primary); margin-top:4px;">${escapeHtml(m.summary || m.detail || m.note || JSON.stringify(m))}</div>
                </div>
              `).join("")}
            </div>` : emptyState("info", "No mistakes logged", "Analyst feedback and Critic reflections populate mistakes.jsonl.")}
          </div>
        </section>

        <section class="card">
          <div class="card-header"><h2 class="card-title">Active Bounded Lessons</h2></div>
          <div class="card-body">
            ${lessons.length ? `<div class="stack" style="gap:9px;">
              ${lessons.map((l) => `
                <div class="agent-tile">
                  <div class="flex-between">
                    <span class="badge badge-cyan">${escapeHtml(l.domain || l.category || "general")}</span>
                    <span class="mono text-sm text-muted">${escapeHtml(l.lesson_id || l.id || "")}</span>
                  </div>
                  <div class="text-sm wrap-break" style="color:var(--text-primary); margin-top:4px;">${escapeHtml(typeof l === "string" ? l : (l.lesson || l.text || l.summary || JSON.stringify(l)))}</div>
                </div>
              `).join("")}
            </div>` : emptyState("brain", "No active lessons yet", "Sanitized lessons synthesized by CriticAgent appear here.")}
          </div>
        </section>
      </div>
    ` : ""}

    ${tab === "replay" ? `
      <section class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Regression Replay Gate</h2>
            <div class="card-subtitle">Replays regression_cases/ against current declarative ruleset</div>
          </div>
          <button type="button" id="run-replay-btn" class="btn btn-primary btn-sm">${icon("play", 13)} Run Regression Replay</button>
        </div>
        <div class="card-body">
          ${replay ? `
            <div class="callout ${replay.failures?.length ? "callout-err" : "callout-ok"} mb-16">
              ${icon(replay.failures?.length ? "xCircle" : "checkCircle", 18)}
              <div>
                <strong>${replay.passed ?? 0} / ${replay.total ?? 0} regression cases passed.</strong>
                ${replay.failures?.length ? ` ${replay.failures.length} failure(s) detected.` : " All checks passed with current rules."}
              </div>
            </div>
            ${replay.failures?.length ? `<pre class="code-block"><code>${escapeHtml(JSON.stringify(replay.failures, null, 2))}</code></pre>` : ""}
          ` : emptyState("checkCircle", "Ready to run regression replay", "Verify that recent rule updates do not regress historical detections.")}
        </div>
      </section>
    ` : ""}`;
}

export function bindLearningView(root, state, ctx) {
  root.querySelectorAll("[data-learning-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.learningTab = btn.getAttribute("data-learning-tab");
      ctx.renderCurrentView();
    });
  });

  root.querySelectorAll("[data-toggle-rule]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const ruleId = btn.getAttribute("data-toggle-rule");
      const currentlyEnabled = btn.getAttribute("data-enabled") === "true";
      const sev = btn.getAttribute("data-severity");
      const nextEnabled = !currentlyEnabled;
      let humanApproved = false;

      if (!nextEnabled && (sev === "HIGH" || sev === "CRITICAL")) {
        const res = await showConfirmModal({
          title: `Disable ${sev} Rule "${ruleId}"?`,
          message: "Monotonic safety floor protects HIGH/CRITICAL rules. Confirm explicit human approval to disable this rule.",
          confirmText: "Approve & Disable",
          danger: true,
          requireNote: true,
          notePlaceholder: "Document why this rule is being disabled…",
        });
        if (!res.confirmed) return;
        humanApproved = true;
        await ctx.updateRule(ruleId, { enabled: false, human_approved: humanApproved, note: res.note || "Human approved in UI" });
        return;
      }

      await ctx.updateRule(ruleId, { enabled: nextEnabled, human_approved: humanApproved });
    });
  });

  root.querySelectorAll("[data-rollback-rule]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const ruleId = btn.getAttribute("data-rollback-rule");
      const res = await showConfirmModal({
        title: `Rollback Rule "${ruleId}"?`,
        message: "Restores the previous saved version of this rule atomically.",
        confirmText: "Rollback Rule",
      });
      if (res.confirmed) await ctx.rollbackRule(ruleId);
    });
  });

  root.querySelector("#episodes-search-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    state.episodeQuery = root.querySelector("#episodes-q")?.value || "";
    await ctx.searchEpisodes(state.episodeQuery);
  });

  root.querySelectorAll("[data-quarantine-decision]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const itemId = btn.getAttribute("data-item-id");
      const decision = btn.getAttribute("data-quarantine-decision");
      await ctx.decideQuarantine(itemId, decision);
    });
  });

  root.querySelector("#run-replay-btn")?.addEventListener("click", async () => {
    await ctx.runReplay();
  });
}

/* ==========================================================================
   5. SECURITY, AUDIT & APPROVALS
   ========================================================================== */
export function renderSecurityView(state) {
  const approvals = state.pendingApprovals || [];
  const auditEntries = state.auditEntries || [];
  const verify = state.auditVerify;
  const scopeText = state.scopeDraft ?? JSON.stringify(state.scopeConfig || {}, null, 2);
  const egressText = state.egressDraft ?? JSON.stringify(state.egressConfig || {}, null, 2);

  return `
    <!-- Pending HITL Approvals + Kill Switch -->
    <section class="card mb-16">
      <div class="card-header">
        <div>
          <h2 class="card-title">${icon("key", 16)} Pending HITL Approvals &amp; Capability Tokens</h2>
          <div class="card-subtitle">Human-in-the-loop gate for external egress and Tier 1/2 requests</div>
        </div>
        <button type="button" id="revoke-all-btn" class="btn btn-danger btn-sm">${icon("stop", 13)} Revoke All Tokens</button>
      </div>
      <div class="card-body">
        ${approvals.length ? `<div class="stack" style="gap:10px;">${approvals.map((a) => renderHitlCard(a)).join("")}</div>`
          : emptyState("shieldCheck", "No pending approvals", "All operations are currently within approved TIER_0_OFFLINE policy.")}
      </div>
    </section>

    <!-- Hash-Chained Audit Log -->
    <section class="card mb-16">
      <div class="card-header">
        <div>
          <h2 class="card-title">${icon("fileText", 16)} Hash-Chained Audit Log (audit_log.jsonl)</h2>
          <div class="card-subtitle">Append-only SHA-256 chain verifying tamper resistance</div>
        </div>
        <div class="flex-row">
          ${verify ? `
            <span class="badge ${verify.valid ? "badge-ok" : "badge-critical"}">
              ${verify.valid ? "CHAIN VALID" : `TAMPERED @ #${escapeHtml(String(verify.broken_at_index ?? "?"))}`} · ${escapeHtml(String(verify.total_entries ?? auditEntries.length))} entries
            </span>
          ` : ""}
          <button type="button" id="verify-audit-btn" class="btn btn-primary btn-sm">${icon("shieldCheck", 13)} Verify Hash Chain</button>
        </div>
      </div>
      <div class="table-wrap" style="max-height:360px; overflow-y:auto;">
        ${auditEntries.length ? `
          <table class="data-table">
            <thead>
              <tr>
                <th>#</th>
                <th>Timestamp</th>
                <th>Action / Event</th>
                <th>Actor / Tier</th>
                <th>Prev Hash</th>
                <th>Entry Hash</th>
              </tr>
            </thead>
            <tbody>
              ${auditEntries.map((entry, idx) => `
                <tr>
                  <td class="mono">${escapeHtml(String(entry.index ?? idx))}</td>
                  <td class="text-sm text-muted">${escapeHtml(formatDateTime(entry.timestamp || entry.created_at))}</td>
                  <td class="wrap-break" style="color:var(--text-primary);">${escapeHtml(entry.action || entry.event || entry.type || "audit_event")}</td>
                  <td class="mono text-sm">${escapeHtml(entry.actor || entry.risk_tier || "—")}</td>
                  <td><span class="hash-snippet" title="${escapeAttr(entry.prev_hash || "")}">${escapeHtml(shortId(entry.prev_hash || "GENESIS", 10))}</span></td>
                  <td><span class="hash-snippet" title="${escapeAttr(entry.entry_hash || "")}">${escapeHtml(shortId(entry.entry_hash || "—", 10))}</span></td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        ` : emptyState("fileText", "No audit entries recorded", "Actions, policy checks, and scan events are appended automatically.")}
      </div>
    </section>

    <!-- Scope & Egress Policy JSON Editors -->
    <div class="two-col-even">
      <section class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Scope Policy (scope.json)</h2>
            <div class="card-subtitle">Fail-closed target scope boundary</div>
          </div>
          <button type="button" id="save-scope-btn" class="btn btn-primary btn-sm">Save Scope</button>
        </div>
        <div class="card-body">
          <textarea id="scope-json-editor" class="textarea" rows="12" aria-label="Scope policy JSON editor">${escapeHtml(scopeText)}</textarea>
          <div id="scope-json-error" class="text-sm text-danger mt-12 hidden"></div>
        </div>
      </section>

      <section class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Egress Allowlist (egress_allowlist.json)</h2>
            <div class="card-subtitle">SSRF-guarded outbound domain/host allowlist</div>
          </div>
          <button type="button" id="save-egress-btn" class="btn btn-primary btn-sm">Save Egress</button>
        </div>
        <div class="card-body">
          <textarea id="egress-json-editor" class="textarea" rows="12" aria-label="Egress allowlist JSON editor">${escapeHtml(egressText)}</textarea>
          <div id="egress-json-error" class="text-sm text-danger mt-12 hidden"></div>
        </div>
      </section>
    </div>`;
}

export function bindSecurityView(root, state, ctx) {
  root.querySelectorAll("[data-hitl-action]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const requestId = btn.getAttribute("data-request-id");
      const decision = btn.getAttribute("data-hitl-action");
      await ctx.decideApproval(requestId, decision);
    });
  });

  root.querySelector("#revoke-all-btn")?.addEventListener("click", async () => {
    const res = await showConfirmModal({
      title: "Revoke All Active Capability Tokens?",
      message: "Emergency kill-switch: immediately invalidates all issued HMAC CapabilityTokens.",
      confirmText: "Revoke All",
      danger: true,
    });
    if (res.confirmed) await ctx.revokeAllTokens();
  });

  root.querySelector("#verify-audit-btn")?.addEventListener("click", async () => {
    await ctx.verifyAudit();
  });

  const scopeEd = root.querySelector("#scope-json-editor");
  const scopeErr = root.querySelector("#scope-json-error");
  scopeEd?.addEventListener("input", () => { state.scopeDraft = scopeEd.value; });

  root.querySelector("#save-scope-btn")?.addEventListener("click", async () => {
    try {
      const parsed = JSON.parse(scopeEd.value || "{}");
      scopeErr.classList.add("hidden");
      await ctx.saveScopeConfig(parsed);
    } catch (err) {
      scopeErr.textContent = `Invalid JSON: ${err.message}`;
      scopeErr.classList.remove("hidden");
      showToast("Scope JSON syntax is invalid.", "error", "Validation Error");
    }
  });

  const egressEd = root.querySelector("#egress-json-editor");
  const egressErr = root.querySelector("#egress-json-error");
  egressEd?.addEventListener("input", () => { state.egressDraft = egressEd.value; });

  root.querySelector("#save-egress-btn")?.addEventListener("click", async () => {
    try {
      const parsed = JSON.parse(egressEd.value || "{}");
      egressErr.classList.add("hidden");
      await ctx.saveEgressConfig(parsed);
    } catch (err) {
      egressErr.textContent = `Invalid JSON: ${err.message}`;
      egressErr.classList.remove("hidden");
      showToast("Egress JSON syntax is invalid.", "error", "Validation Error");
    }
  });
}

/* ==========================================================================
   6. MODELS & SETTINGS
   ========================================================================== */
export function renderSettingsView(state) {
  const m = state.modelsConfig || {};
  const activeProvider = m.active_provider || m.provider || "offline";
  const activeModel = m.active_model || m.model || "deterministic-offline";
  const ollamaUrl = m.ollama_url || m.base_url || "http://127.0.0.1:11434";
  const ollamaModels = Array.isArray(m.ollama_models) ? m.ollama_models : [];
  const timeoutSec = m.timeout_sec ?? 90;

  return `
    <div class="callout mb-16">
      ${icon("shieldCheck", 18)}
      <div>
        <strong>Local-First Offline Default:</strong> CyberGuard runs cleanly with zero API keys, zero GPU, and zero external internet access using the built-in deterministic heuristic engine. Connect a local Ollama instance on loopback (<code>127.0.0.1:11434</code>) or an opt-in OpenAI-compatible endpoint only if desired.
      </div>
    </div>

    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">${icon("cpu", 16)} Model &amp; Provider Configuration</h2>
          <div class="card-subtitle">Active: <span class="mono text-cyan">${escapeHtml(activeProvider)}</span> · <span class="mono">${escapeHtml(activeModel)}</span></div>
        </div>
        <button type="button" id="refresh-models-btn" class="btn btn-ghost btn-sm">${icon("refresh", 13)} Detect Ollama Models</button>
      </div>
      <form id="models-config-form" class="card-body">
        <div class="form-grid">
          <div class="form-field">
            <label class="form-label" for="model-provider">Provider Mode</label>
            <select id="model-provider" name="provider" class="select">
              <option value="offline" ${activeProvider === "offline" ? "selected" : ""}>offline — Deterministic Local Engine (Default)</option>
              <option value="ollama" ${activeProvider === "ollama" ? "selected" : ""}>ollama — Local Loopback LLM</option>
              <option value="openai_compat" ${activeProvider === "openai_compat" ? "selected" : ""}>openai_compat — Opt-in Compatible Endpoint</option>
            </select>
          </div>

          <div class="form-field">
            <label class="form-label" for="model-name">Model Name</label>
            <input id="model-name" name="model" type="text" class="input mono" list="ollama-models-datalist" value="${escapeAttr(activeModel)}" placeholder="deterministic-offline">
            <datalist id="ollama-models-datalist">
              ${ollamaModels.map((name) => `<option value="${escapeAttr(name)}"></option>`).join("")}
            </datalist>
            <span class="form-hint">Auto-detected Ollama models: ${ollamaModels.length ? ollamaModels.map((n) => `<code>${escapeHtml(n)}</code>`).join(", ") : "none detected"}</span>
          </div>

          <div class="form-field">
            <label class="form-label" for="model-base-url">Ollama / Endpoint Base URL</label>
            <input id="model-base-url" name="base_url" type="url" class="input mono" value="${escapeAttr(ollamaUrl)}" placeholder="http://127.0.0.1:11434">
            <span class="form-hint">Loopback recommended (<code>http://127.0.0.1:11434</code>).</span>
          </div>

          <div class="form-field">
            <label class="form-label" for="model-timeout">Request Timeout (seconds)</label>
            <input id="model-timeout" name="timeout_sec" type="number" min="10" max="300" class="input mono" value="${escapeAttr(String(timeoutSec))}">
            <span class="form-hint">Recommended 60–120s for local quantized models.</span>
          </div>
        </div>

        <div class="flex-between mt-16">
          <div class="text-sm text-muted">Changes take effect immediately for subsequent scans.</div>
          <button type="submit" class="btn btn-primary">${icon("check", 15)} Save Model Settings</button>
        </div>
      </form>
    </section>

    ${ollamaModels.length ? `
      <section class="card mt-16">
        <div class="card-header"><h3 class="card-title">Detected Local Ollama Models</h3></div>
        <div class="card-body flex-row">
          ${ollamaModels.map((name) => `
            <button type="button" class="btn btn-ghost btn-sm" data-pick-model="${escapeAttr(name)}">${escapeHtml(name)}</button>
          `).join("")}
        </div>
      </section>
    ` : ""}`;
}

export function bindSettingsView(root, _state, ctx) {
  root.querySelector("#refresh-models-btn")?.addEventListener("click", () => ctx.loadModels(true));

  root.querySelectorAll("[data-pick-model]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const name = btn.getAttribute("data-pick-model");
      const prov = root.querySelector("#model-provider");
      const modelInput = root.querySelector("#model-name");
      if (prov) prov.value = "ollama";
      if (modelInput) modelInput.value = name;
      showToast(`Selected Ollama model: ${name}. Click Save to apply.`, "info");
    });
  });

  root.querySelector("#models-config-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    await ctx.saveModelsConfig({
      provider: String(fd.get("provider") || "offline"),
      model: String(fd.get("model") || "deterministic-offline").trim(),
      base_url: String(fd.get("base_url") || "http://127.0.0.1:11434").trim(),
      timeout_sec: Number(fd.get("timeout_sec") || 90),
    });
  });
}

export { loadingState, normalizeList };
