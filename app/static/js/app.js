/**
 * CyberGuard Multi-Agent AI — SPA Bootstrap, Router & SSE Stream Manager
 */

import { api } from "./api.js";
import { normalizeList, showToast, loadingState } from "./components.js";
import {
  renderOverview,
  bindOverview,
  renderScanView,
  bindScanView,
  renderFindingsView,
  bindFindingsView,
  renderLearningView,
  bindLearningView,
  renderSecurityView,
  bindSecurityView,
  renderSettingsView,
  bindSettingsView,
} from "./views.js";

const VIEW_META = {
  overview: { title: "Command Center", subtitle: "Strictly defensive local-first multi-agent cybersecurity platform" },
  scan: { title: "New Scan & Live Trace", subtitle: "Launch defensive scans and monitor real-time multi-agent execution" },
  findings: { title: "Findings & Remediation", subtitle: "Inspect evidence, draft-only playbooks, and feed analyst verdicts" },
  learning: { title: "Self-Learning Console", subtitle: "Declarative rules, episodic FTS5 memory, quarantine & replay" },
  security: { title: "Security, Audit & HITL", subtitle: "Capability tokens, hash-chained audit verification & scope policies" },
  settings: { title: "Models & Settings", subtitle: "Configure offline-first engine, local Ollama, or opt-in providers" },
};

const state = {
  currentView: "overview",
  health: null,
  scans: [],
  findings: [],
  expandedFindings: new Set(),
  findingFilters: { q: "", scan_id: "", domain: "", severity: "", verdict: "" },
  learningSummary: null,
  learningTab: "rules",
  rules: [],
  rulesVersion: null,
  episodes: [],
  episodeQuery: "",
  mistakes: [],
  lessons: [],
  quarantine: [],
  replayResult: null,
  pendingApprovals: [],
  auditEntries: [],
  auditVerify: null,
  scopeConfig: null,
  scopeDraft: null,
  egressConfig: null,
  egressDraft: null,
  modelsConfig: null,
  scanForm: {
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
  },
  activeScan: null,
};

let activeEventSource = null;
let pollTimer = null;

function stopLiveTracking() {
  if (activeEventSource) {
    activeEventSource.close();
    activeEventSource = null;
  }
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

function updateChrome() {
  const meta = VIEW_META[state.currentView] || VIEW_META.overview;
  const titleEl = document.getElementById("page-title");
  const subEl = document.getElementById("page-subtitle");
  if (titleEl) titleEl.textContent = meta.title;
  if (subEl) subEl.textContent = meta.subtitle;

  document.querySelectorAll(".nav-item[data-view]").forEach((btn) => {
    const isActive = btn.getAttribute("data-view") === state.currentView;
    btn.classList.toggle("active", isActive);
    if (isActive) btn.setAttribute("aria-current", "page");
    else btn.removeAttribute("aria-current");
  });

  // Sidebar live connection indicator
  const dot = document.getElementById("sidebar-status-dot");
  const statusLabel = document.getElementById("sidebar-status-label");
  const verEl = document.getElementById("sidebar-version");
  const modePill = document.getElementById("topbar-mode-pill");

  if (state.health) {
    if (dot) dot.className = `status-dot ${state.health.db_ok === false ? "status-dot-warn" : "status-dot-ok"}`;
    if (statusLabel) statusLabel.textContent = "API Connected";
    if (verEl) verEl.textContent = `v${state.health.version || "1.0.0"} · Defensive`;
    if (modePill) {
      const prov = state.health.active_provider || "offline";
      modePill.textContent = prov === "offline" ? "Offline-First" : `Provider: ${prov}`;
      modePill.className = `pill ${prov === "offline" ? "pill-offline" : "pill-ok"}`;
    }
  } else {
    if (dot) dot.className = "status-dot status-dot-err";
    if (statusLabel) statusLabel.textContent = "Backend Unreachable";
    if (modePill) {
      modePill.textContent = "Disconnected";
      modePill.className = "pill pill-err";
    }
  }

  // Sidebar badges
  const setBadge = (id, count) => {
    const el = document.getElementById(id);
    if (!el) return;
    if (count > 0) {
      el.textContent = String(count);
      el.classList.remove("hidden");
    } else {
      el.classList.add("hidden");
    }
  };
  setBadge("nav-badge-findings", state.findings.length);
  setBadge("nav-badge-quarantine", Number(state.learningSummary?.pending_quarantine ?? state.quarantine.length ?? 0));
  setBadge("nav-badge-approvals", state.pendingApprovals.length);

  const scanLive = document.getElementById("nav-badge-scan");
  if (scanLive) {
    const running = state.activeScan && ["QUEUED", "RUNNING", "AWAITING_HITL"].includes(String(state.activeScan.status || "").toUpperCase());
    scanLive.classList.toggle("hidden", !running);
  }
}

function renderCurrentView() {
  const main = document.getElementById("main-content");
  if (!main) return;
  updateChrome();

  switch (state.currentView) {
    case "overview":
      main.innerHTML = renderOverview(state);
      bindOverview(main, ctx);
      break;
    case "scan":
      main.innerHTML = renderScanView(state);
      bindScanView(main, state, ctx);
      break;
    case "findings":
      main.innerHTML = renderFindingsView(state);
      bindFindingsView(main, state, ctx);
      break;
    case "learning":
      main.innerHTML = renderLearningView(state);
      bindLearningView(main, state, ctx);
      break;
    case "security":
      main.innerHTML = renderSecurityView(state);
      bindSecurityView(main, state, ctx);
      break;
    case "settings":
      main.innerHTML = renderSettingsView(state);
      bindSettingsView(main, state, ctx);
      break;
    default:
      state.currentView = "overview";
      main.innerHTML = renderOverview(state);
      bindOverview(main, ctx);
  }
}

function closeMobileSidebar() {
  document.getElementById("sidebar")?.classList.remove("open");
  document.getElementById("sidebar-backdrop")?.classList.remove("open");
  document.getElementById("menu-toggle")?.setAttribute("aria-expanded", "false");
}

async function safeCall(fn, fallback = null, showErr = false, errTitle = "API Error") {
  try {
    return await fn();
  } catch (err) {
    if (showErr) showToast(err.message || "Request failed", "error", errTitle);
    return fallback;
  }
}

async function loadHealthAndBadges() {
  const [health, learning, approvals, findingsRes, scansRes] = await Promise.all([
    safeCall(() => api.health(), null),
    safeCall(() => api.learningSummary(), state.learningSummary),
    safeCall(() => api.pendingApprovals(), null),
    safeCall(() => api.listFindings(), null),
    safeCall(() => api.listScans(), null),
  ]);
  if (health) state.health = health;
  else state.health = null;
  if (learning) state.learningSummary = learning;
  if (approvals) state.pendingApprovals = normalizeList(approvals, "approvals");
  if (findingsRes) state.findings = normalizeList(findingsRes, "findings");
  if (scansRes) state.scans = normalizeList(scansRes, "scans");
  updateChrome();
}

async function loadViewData(view) {
  switch (view) {
    case "overview":
      await loadHealthAndBadges();
      break;
    case "scan":
      await safeCall(async () => {
        const res = await api.pendingApprovals();
        state.pendingApprovals = normalizeList(res, "approvals");
      });
      break;
    case "findings":
      await Promise.all([
        ctx.refreshFindings(false),
        safeCall(async () => {
          const s = await api.listScans();
          state.scans = normalizeList(s, "scans");
        }),
      ]);
      break;
    case "learning":
      await Promise.all([
        safeCall(async () => { state.learningSummary = await api.learningSummary(); }),
        safeCall(async () => {
          const r = await api.listRules();
          state.rules = normalizeList(r, "rules");
          state.rulesVersion = r?.version ?? state.rulesVersion;
        }),
        safeCall(async () => {
          const ep = await api.learningEpisodes({ limit: 50, q: state.episodeQuery });
          state.episodes = normalizeList(ep, "episodes");
        }),
        safeCall(async () => {
          const mk = await api.learningMistakes(50);
          state.mistakes = normalizeList(mk, "mistakes");
        }),
        safeCall(async () => {
          const ls = await api.learningLessons();
          state.lessons = normalizeList(ls, "lessons");
        }),
        safeCall(async () => {
          const q = await api.learningQuarantine();
          state.quarantine = normalizeList(q, "items");
        }),
      ]);
      break;
    case "security":
      await Promise.all([
        safeCall(async () => {
          const a = await api.pendingApprovals();
          state.pendingApprovals = normalizeList(a, "approvals");
        }),
        safeCall(async () => {
          const au = await api.listAudit(100);
          state.auditEntries = normalizeList(au, "entries");
        }),
        safeCall(async () => {
          state.scopeConfig = await api.getScopeConfig();
          state.scopeDraft = JSON.stringify(state.scopeConfig || {}, null, 2);
        }),
        safeCall(async () => {
          state.egressConfig = await api.getEgressConfig();
          state.egressDraft = JSON.stringify(state.egressConfig || {}, null, 2);
        }),
      ]);
      break;
    case "settings":
      await ctx.loadModels(false);
      break;
  }
}

function appendTraceEvent(ev) {
  if (!state.activeScan) return;
  if (!Array.isArray(state.activeScan.events)) state.activeScan.events = [];
  state.activeScan.events.push(ev);
  if (state.currentView === "scan") renderCurrentView();
}

function startPollingFallback(runId) {
  if (pollTimer) return;
  if (state.activeScan) state.activeScan.streamMode = "polling";

  pollTimer = setInterval(async () => {
    try {
      const scan = await api.getScan(runId);
      if (!state.activeScan || state.activeScan.run_id !== runId) {
        stopLiveTracking();
        return;
      }
      state.activeScan = {
        ...state.activeScan,
        ...scan,
        run_id: scan.run_id || runId,
        events: normalizeList(scan.agent_events || scan.events, "agent_events"),
        streamMode: "polling",
      };
      const done = !["QUEUED", "RUNNING", "AWAITING_HITL"].includes(String(scan.status || "").toUpperCase());
      if (done) {
        stopLiveTracking();
        await loadHealthAndBadges();
      }
      if (state.currentView === "scan") renderCurrentView();
      else updateChrome();
    } catch {
      // Keep retrying silently while scan runs
    }
  }, 1500);
}

function startSseStream(runId) {
  stopLiveTracking();
  if (state.activeScan) state.activeScan.streamMode = "SSE";

  const sseTypes = ["stage_start", "stage_complete", "finding", "approval_required", "learning_update", "scan_complete", "error"];
  let closedCleanly = false;

  try {
    const es = new EventSource(api.streamScanUrl(runId));
    activeEventSource = es;

    const handleEvent = async (evtName, raw) => {
      let data = raw;
      try {
        data = JSON.parse(raw);
      } catch {
        data = { message: raw };
      }

      const normalized = {
        event: evtName,
        timestamp: data?.timestamp || data?.created_at || new Date().toISOString(),
        agent: data?.agent || data?.stage || "orchestrator",
        message: data?.message || data?.summary || data?.title || JSON.stringify(data),
        payload: data,
      };
      appendTraceEvent(normalized);

      if (evtName === "approval_required") {
        showToast("HITL approval required for an external request.", "warn", "Approval Gate");
        const approvals = await safeCall(() => api.pendingApprovals(), null);
        if (approvals) state.pendingApprovals = normalizeList(approvals, "approvals");
        if (state.activeScan) state.activeScan.status = "AWAITING_HITL";
        updateChrome();
        if (state.currentView === "scan") renderCurrentView();
      }

      if (evtName === "learning_update") {
        showToast(normalized.message, "info", "Self-Learning Update");
      }

      if (evtName === "scan_complete" || evtName === "error") {
        closedCleanly = true;
        stopLiveTracking();
        const finalScan = await safeCall(() => api.getScan(runId), null);
        if (finalScan) {
          state.activeScan = {
            ...state.activeScan,
            ...finalScan,
            events: state.activeScan.events.length
              ? state.activeScan.events
              : normalizeList(finalScan.agent_events || finalScan.events, "agent_events"),
            streamMode: "completed",
          };
        } else if (state.activeScan) {
          state.activeScan.status = evtName === "error" ? "FAILED" : "COMPLETED";
          state.activeScan.streamMode = "completed";
        }
        await loadHealthAndBadges();
        showToast(
          evtName === "error" ? "Scan ended with errors." : "Scan completed and self-learning updated.",
          evtName === "error" ? "error" : "success",
          "Scan Complete",
        );
        if (state.currentView === "scan") renderCurrentView();
      }
    };

    for (const evtName of sseTypes) {
      es.addEventListener(evtName, (e) => handleEvent(evtName, e.data));
    }
    es.onmessage = (e) => handleEvent("message", e.data);

    es.onerror = () => {
      if (closedCleanly) return;
      es.close();
      activeEventSource = null;
      startPollingFallback(runId);
      if (state.currentView === "scan") renderCurrentView();
    };
  } catch {
    startPollingFallback(runId);
  }
}

const ctx = {
  renderCurrentView,

  async navigate(view) {
    if (!VIEW_META[view]) view = "overview";
    state.currentView = view;
    window.location.hash = `#${view}`;
    closeMobileSidebar();

    const main = document.getElementById("main-content");
    if (main) main.innerHTML = loadingState(`Loading ${VIEW_META[view].title}…`);
    updateChrome();

    await loadViewData(view);
    renderCurrentView();
  },

  async refreshActive() {
    await loadHealthAndBadges();
    await loadViewData(state.currentView);
    renderCurrentView();
    showToast("View refreshed.", "info");
  },

  async launchScan(payload) {
    try {
      const res = await api.createScan(payload);
      const runId = res.run_id || res.id;
      if (!runId) {
        throw new Error("API response missing run_id");
      }
      state.activeScan = {
        run_id: runId,
        target: payload.target,
        mode: payload.mode,
        domains: payload.domains,
        status: res.status || "QUEUED",
        events: [
          {
            event: "stage_start",
            agent: "ScopeGuard",
            timestamp: res.created_at || new Date().toISOString(),
            message: `Scan ${runId} queued (${payload.mode}) for ${payload.target}`,
          },
        ],
        findings: [],
        remediation_plans: [],
        streamMode: "connecting",
      };
      showToast(`Scan ${runId.slice(0, 10)}… launched.`, "success", "Multi-Agent Scan");
      renderCurrentView();
      startSseStream(runId);
      loadHealthAndBadges();
    } catch (err) {
      showToast(err.message || "Failed to launch scan.", "error", "Scan Launch Failed");
    }
  },

  async openScanTrace(runId) {
    stopLiveTracking();
    state.currentView = "scan";
    window.location.hash = "#scan";
    const main = document.getElementById("main-content");
    if (main) main.innerHTML = loadingState("Loading scan trace…");
    updateChrome();

    const scan = await safeCall(() => api.getScan(runId), null, true, "Failed to load scan");
    if (scan) {
      state.activeScan = {
        ...scan,
        run_id: scan.run_id || runId,
        events: normalizeList(scan.agent_events || scan.events, "agent_events"),
        streamMode: "recorded",
      };
      const isActive = ["QUEUED", "RUNNING", "AWAITING_HITL"].includes(String(scan.status || "").toUpperCase());
      if (isActive) startSseStream(runId);
    }
    renderCurrentView();
  },

  async abortActiveScan() {
    if (!state.activeScan?.run_id) return;
    const runId = state.activeScan.run_id;
    try {
      await api.abortScan(runId);
      stopLiveTracking();
      state.activeScan.status = "ABORTED";
      state.activeScan.streamMode = "aborted";
      appendTraceEvent({
        event: "error",
        agent: "orchestrator",
        timestamp: new Date().toISOString(),
        message: "Scan aborted by operator.",
      });
      showToast(`Scan ${runId.slice(0, 10)}… aborted.`, "warn", "Scan Aborted");
      renderCurrentView();
    } catch (err) {
      showToast(err.message, "error", "Abort Failed");
    }
  },

  async exportActiveScan(format) {
    if (!state.activeScan?.run_id) return;
    try {
      const filename = await api.exportScan(state.activeScan.run_id, format);
      showToast(`Downloaded ${filename}`, "success", "Report Exported");
    } catch (err) {
      showToast(err.message, "error", "Export Failed");
    }
  },

  async refreshFindings(shouldRender = true) {
    const res = await safeCall(() => api.listFindings(state.findingFilters), null, true, "Findings Error");
    if (res) state.findings = normalizeList(res, "findings");
    updateChrome();
    if (shouldRender && state.currentView === "findings") renderCurrentView();
  },

  async submitFeedback(findingId, verdict, note) {
    try {
      await api.submitFindingFeedback(findingId, { verdict, note: note || undefined });
      showToast(`Marked as ${verdict}. Self-learning engine updated.`, "success", "Feedback Recorded");
      await Promise.all([
        ctx.refreshFindings(false),
        safeCall(async () => { state.learningSummary = await api.learningSummary(); }),
      ]);
      renderCurrentView();
    } catch (err) {
      showToast(err.message, "error", "Feedback Error");
    }
  },

  async updateRule(ruleId, payload) {
    try {
      await api.updateRule(ruleId, payload);
      showToast(`Rule ${ruleId} updated atomically.`, "success", "Rule Saved");
      const r = await api.listRules();
      state.rules = normalizeList(r, "rules");
      state.rulesVersion = r?.version ?? state.rulesVersion;
      renderCurrentView();
    } catch (err) {
      showToast(err.message, "error", "Rule Update Failed");
    }
  },

  async rollbackRule(ruleId) {
    try {
      await api.rollbackRule(ruleId);
      showToast(`Rule ${ruleId} rolled back to previous version.`, "success", "Rollback Complete");
      const r = await api.listRules();
      state.rules = normalizeList(r, "rules");
      state.rulesVersion = r?.version ?? state.rulesVersion;
      renderCurrentView();
    } catch (err) {
      showToast(err.message, "error", "Rollback Failed");
    }
  },

  async searchEpisodes(q) {
    const res = await safeCall(() => api.learningEpisodes({ limit: 50, q }), null, true, "FTS5 Search Error");
    if (res) state.episodes = normalizeList(res, "episodes");
    renderCurrentView();
  },

  async decideQuarantine(itemId, decision) {
    try {
      await api.decideQuarantine(itemId, { decision });
      showToast(`Quarantine item ${decision === "approve" ? "approved" : "rejected"}.`, "success", "Quarantine Updated");
      const [q, s, r] = await Promise.all([
        safeCall(() => api.learningQuarantine(), []),
        safeCall(() => api.learningSummary(), state.learningSummary),
        safeCall(() => api.listRules(), null),
      ]);
      state.quarantine = normalizeList(q, "items");
      state.learningSummary = s;
      if (r) state.rules = normalizeList(r, "rules");
      renderCurrentView();
    } catch (err) {
      showToast(err.message, "error", "Quarantine Decision Failed");
    }
  },

  async runReplay() {
    try {
      state.replayResult = await api.runReplay();
      showToast(
        `Replay complete: ${state.replayResult.passed ?? 0}/${state.replayResult.total ?? 0} passed.`,
        state.replayResult.failures?.length ? "warn" : "success",
        "Regression Replay",
      );
      renderCurrentView();
    } catch (err) {
      showToast(err.message, "error", "Replay Failed");
    }
  },

  async decideApproval(requestId, decision) {
    try {
      await api.decideApproval(requestId, { decision });
      showToast(`Approval request ${decision === "approve" ? "approved" : "denied"}.`, "success", "HITL Gate");
      const approvals = await safeCall(() => api.pendingApprovals(), []);
      state.pendingApprovals = normalizeList(approvals, "approvals");
      updateChrome();
      renderCurrentView();
    } catch (err) {
      showToast(err.message, "error", "Approval Error");
    }
  },

  async revokeAllTokens() {
    try {
      await api.revokeAllTokens();
      showToast("All active HMAC capability tokens revoked.", "warn", "Kill-Switch Executed");
      const approvals = await safeCall(() => api.pendingApprovals(), []);
      state.pendingApprovals = normalizeList(approvals, "approvals");
      renderCurrentView();
    } catch (err) {
      showToast(err.message, "error", "Revoke Failed");
    }
  },

  async verifyAudit() {
    try {
      state.auditVerify = await api.verifyAudit();
      showToast(
        state.auditVerify.valid
          ? `Audit hash chain verified (${state.auditVerify.total_entries ?? 0} entries).`
          : `Tampering detected at index ${state.auditVerify.broken_at_index ?? "?"}!`,
        state.auditVerify.valid ? "success" : "error",
        "Audit Chain Verification",
      );
      renderCurrentView();
    } catch (err) {
      showToast(err.message, "error", "Verification Failed");
    }
  },

  async saveScopeConfig(payload) {
    try {
      state.scopeConfig = await api.updateScopeConfig(payload);
      state.scopeDraft = JSON.stringify(state.scopeConfig || payload, null, 2);
      showToast("Scope policy saved.", "success", "scope.json Updated");
      renderCurrentView();
    } catch (err) {
      showToast(err.message, "error", "Scope Save Failed");
    }
  },

  async saveEgressConfig(payload) {
    try {
      state.egressConfig = await api.updateEgressConfig(payload);
      state.egressDraft = JSON.stringify(state.egressConfig || payload, null, 2);
      showToast("Egress allowlist saved.", "success", "egress_allowlist.json Updated");
      renderCurrentView();
    } catch (err) {
      showToast(err.message, "error", "Egress Save Failed");
    }
  },

  async loadModels(notify = false) {
    const res = await safeCall(() => api.getModels(), null, notify, "Models Error");
    if (res) {
      state.modelsConfig = res;
      if (notify) {
        const count = Array.isArray(res.ollama_models) ? res.ollama_models.length : 0;
        showToast(`Detected ${count} local Ollama model(s).`, "info", "Models Refreshed");
      }
    }
    if (state.currentView === "settings" && notify) renderCurrentView();
  },

  async saveModelsConfig(payload) {
    try {
      await api.updateModelsConfig(payload);
      showToast(`Active provider set to ${payload.provider} (${payload.model}).`, "success", "Settings Saved");
      await Promise.all([ctx.loadModels(false), loadHealthAndBadges()]);
      renderCurrentView();
    } catch (err) {
      showToast(err.message, "error", "Model Settings Error");
    }
  },
};

function setupShellEvents() {
  document.querySelectorAll(".nav-item[data-view]").forEach((btn) => {
    btn.addEventListener("click", () => ctx.navigate(btn.getAttribute("data-view")));
  });

  document.getElementById("topbar-new-scan-btn")?.addEventListener("click", () => ctx.navigate("scan"));
  document.getElementById("global-refresh-btn")?.addEventListener("click", () => ctx.refreshActive());

  const menuBtn = document.getElementById("menu-toggle");
  const sidebar = document.getElementById("sidebar");
  const backdrop = document.getElementById("sidebar-backdrop");

  menuBtn?.addEventListener("click", () => {
    const open = sidebar?.classList.toggle("open");
    backdrop?.classList.toggle("open", open);
    menuBtn.setAttribute("aria-expanded", open ? "true" : "false");
  });
  backdrop?.addEventListener("click", closeMobileSidebar);

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeMobileSidebar();
  });

  window.addEventListener("hashchange", () => {
    const target = window.location.hash.replace(/^#/, "");
    if (VIEW_META[target] && target !== state.currentView) {
      ctx.navigate(target);
    }
  });
}

async function bootstrap() {
  setupShellEvents();
  const initialHash = window.location.hash.replace(/^#/, "");
  if (VIEW_META[initialHash]) state.currentView = initialHash;

  await loadHealthAndBadges();
  await loadViewData(state.currentView);
  renderCurrentView();
}

bootstrap();
