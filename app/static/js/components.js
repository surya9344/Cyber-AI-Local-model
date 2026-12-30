/**
 * CyberGuard Multi-Agent AI — Reusable UI Components & Security Helpers
 * Strict XSS safety: every dynamic value MUST pass through escapeHtml() or textContent.
 */

const ESCAPE_MAP = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
  "`": "&#96;",
};

export function escapeHtml(value) {
  if (value === null || value === undefined) return "";
  return String(value).replace(/[&<>"'`]/g, (ch) => ESCAPE_MAP[ch]);
}

export function escapeAttr(value) {
  return escapeHtml(value);
}

export function normalizeList(res, key) {
  if (Array.isArray(res)) return res;
  if (res && typeof res === "object") {
    if (key && Array.isArray(res[key])) return res[key];
    for (const candidate of ["items", "entries", "records", "data", "results"]) {
      if (Array.isArray(res[candidate])) return res[candidate];
    }
  }
  return [];
}

export function formatTime(iso) {
  if (!iso) return "--:--:--";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso).slice(0, 8);
  return d.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function formatDateTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString([], {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

export function formatPct(val, digits = 0) {
  const num = Number(val);
  if (!Number.isFinite(num)) return "—";
  const pct = num <= 1 && num >= 0 ? num * 100 : num;
  return `${pct.toFixed(digits)}%`;
}

export function shortId(id, len = 10) {
  if (!id) return "—";
  const s = String(id);
  return s.length > len ? `${s.slice(0, len)}…` : s;
}

/* Inline SVG Icon Library — 100% offline */
const ICONS = {
  shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
  shieldCheck: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/>',
  radar: '<circle cx="12" cy="12" r="9"/><path d="M12 12l4.5-4.5"/><circle cx="12" cy="12" r="2.5"/>',
  activity: '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>',
  alert: '<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
  brain: '<path d="M9.5 2A2.5 2.5 0 0 1 12 4.5v15a2.5 2.5 0 0 1-4.96.44 2.5 2.5 0 0 1-2.96-3.08 3 3 0 0 1-.34-5.58 2.5 2.5 0 0 1 1.32-4.24 2.5 2.5 0 0 1 1.98-3A2.5 2.5 0 0 1 9.5 2Z"/><path d="M14.5 2A2.5 2.5 0 0 0 12 4.5v15a2.5 2.5 0 0 0 4.96.44 2.5 2.5 0 0 0 2.96-3.08 3 3 0 0 0 .34-5.58 2.5 2.5 0 0 0-1.32-4.24 2.5 2.5 0 0 0-1.98-3A2.5 2.5 0 0 0 14.5 2Z"/>',
  play: '<polygon points="5 3 19 12 5 21 5 3"/>',
  stop: '<rect x="5" y="5" width="14" height="14" rx="2"/>',
  download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>',
  check: '<polyline points="20 6 9 17 4 12"/>',
  checkCircle: '<circle cx="12" cy="12" r="9"/><path d="M9 12l2 2 4-4"/>',
  x: '<line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>',
  xCircle: '<circle cx="12" cy="12" r="9"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/>',
  copy: '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
  refresh: '<polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/>',
  search: '<circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>',
  chevronDown: '<polyline points="6 9 12 15 18 9"/>',
  terminal: '<polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/>',
  server: '<rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/>',
  globe: '<circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>',
  code: '<polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/>',
  lock: '<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
  rotateCcw: '<polyline points="1 4 1 10 7 10"/><path d="M3.51 15a9 9 0 1 0 2.13-9.36L1 10"/>',
  info: '<circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/>',
  cpu: '<rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="9" y1="20" x2="9" y2="23"/><line x1="15" y1="20" x2="15" y2="23"/>',
  fileText: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/>',
  key: '<circle cx="7.5" cy="15.5" r="5.5"/><path d="M21 2l-9.6 9.6"/><path d="M15.5 7.5l3 3L22 7l-3-3"/>',
  layers: '<polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/>',
};

export function icon(name, size = 16) {
  const path = ICONS[name] || ICONS.info;
  return `<svg viewBox="0 0 24 24" width="${Number(size)}" height="${Number(size)}" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${path}</svg>`;
}

/* Badges */
export function severityBadge(severity) {
  const sev = String(severity || "INFO").toUpperCase();
  const cls = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].includes(sev) ? sev.toLowerCase() : "info";
  return `<span class="badge badge-${cls}">${escapeHtml(sev)}</span>`;
}

export function domainBadge(domain) {
  const d = String(domain || "unknown").toLowerCase();
  return `<span class="badge badge-domain">${escapeHtml(d)}</span>`;
}

export function verdictBadge(verdict) {
  const v = String(verdict || "pending").toLowerCase();
  let cls = "badge-info";
  let label = v;
  if (v === "confirmed") {
    cls = "badge-critical";
    label = "confirmed";
  } else if (v === "false_positive") {
    cls = "badge-ok";
    label = "false positive";
  } else if (v === "accepted_risk") {
    cls = "badge-cyan";
    label = "accepted risk";
  } else if (v === "inconclusive_blocked") {
    cls = "badge-warn";
    label = "inconclusive (blocked)";
  } else if (v === "unverified_offline") {
    cls = "badge-info";
    label = "unverified offline";
  } else if (v === "pending") {
    cls = "badge-cyan";
    label = "pending";
  }
  return `<span class="badge ${cls}">${escapeHtml(label)}</span>`;
}

export function statusBadge(status) {
  const s = String(status || "UNKNOWN").toUpperCase();
  let cls = "badge-info";
  if (s === "COMPLETED") cls = "badge-ok";
  else if (s === "RUNNING" || s === "QUEUED") cls = "badge-cyan";
  else if (s === "AWAITING_HITL" || s === "DEGRADED_OFFLINE" || s === "HALTED_BUDGET") cls = "badge-warn";
  else if (s === "ABORTED" || s === "FAILED") cls = "badge-err";
  return `<span class="badge ${cls}">${escapeHtml(s)}</span>`;
}

export function provenanceBadge(tag) {
  const t = String(tag || "TRUSTED_INTERNAL").toUpperCase();
  let cls = "badge-ok";
  if (t === "UNTRUSTED_EXTERNAL") cls = "badge-warn";
  else if (t === "VERIFIED_FEED") cls = "badge-cyan";
  return `<span class="badge ${cls}">${escapeHtml(t)}</span>`;
}

/* Inline SVG Radial Risk Posture Gauge (0–100) */
export function renderRiskGauge(rawScore, size = 104) {
  const score = Math.max(0, Math.min(100, Math.round(Number(rawScore) || 0)));
  const radius = 40;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (score / 100) * circumference;

  let color = "#10b981";
  let label = "LOW RISK";
  if (score >= 75) {
    color = "#f43f5e";
    label = "CRITICAL";
  } else if (score >= 50) {
    color = "#fb923c";
    label = "HIGH";
  } else if (score >= 25) {
    color = "#fbbf24";
    label = "MODERATE";
  }

  return `
    <div class="gauge-wrap">
      <svg class="gauge-svg" viewBox="0 0 100 100" width="${Number(size)}" height="${Number(size)}" role="img" aria-label="Risk score ${score} out of 100, ${label}">
        <circle cx="50" cy="50" r="${radius}" fill="none" stroke="#1e2d44" stroke-width="10"/>
        <circle cx="50" cy="50" r="${radius}" fill="none" stroke="${color}" stroke-width="10"
          stroke-linecap="round" stroke-dasharray="${circumference.toFixed(1)}"
          stroke-dashoffset="${offset.toFixed(1)}" transform="rotate(-90 50 50)"/>
        <text x="50" y="49" text-anchor="middle" fill="#e6edf7" font-family="ui-monospace, monospace" font-size="22" font-weight="800">${score}</text>
        <text x="50" y="65" text-anchor="middle" fill="#6e8099" font-family="ui-sans-serif, sans-serif" font-size="8.5" font-weight="700" letter-spacing="0.06em">/ 100</text>
      </svg>
      <div>
        <div class="fw-700" style="color:${color}; font-size:13px; letter-spacing:0.04em;">${escapeHtml(label)}</div>
        <div class="text-muted text-sm">Risk posture score</div>
      </div>
    </div>`;
}

/* Horizontal Severity Bar Chart */
export function renderSeverityBars(counts = {}) {
  const rows = [
    { key: "CRITICAL", color: "#f43f5e" },
    { key: "HIGH", color: "#fb923c" },
    { key: "MEDIUM", color: "#fbbf24" },
    { key: "LOW", color: "#38bdf8" },
    { key: "INFO", color: "#94a3b8" },
  ];
  const values = rows.map((r) => Number(counts[r.key] || counts[r.key.toLowerCase()] || 0));
  const maxVal = Math.max(1, ...values);

  return `
    <div class="bar-chart" role="img" aria-label="Findings by severity distribution">
      ${rows.map((r, i) => {
        const val = values[i];
        const pct = Math.round((val / maxVal) * 100);
        return `
          <div class="bar-row">
            <span class="bar-label">${escapeHtml(r.key)}</span>
            <div class="bar-track"><div class="bar-fill" style="width:${pct}%; background:${r.color};"></div></div>
            <span class="bar-count">${val}</span>
          </div>`;
      }).join("")}
    </div>`;
}

/* Horizontal Mistake Taxonomy Breakdown Chart */
export function renderMistakeBars(breakdown = {}) {
  const entries = Object.entries(breakdown || {}).sort((a, b) => Number(b[1]) - Number(a[1]));
  if (!entries.length) {
    return `<div class="text-muted text-sm">No mistakes logged yet. Run scans and provide analyst feedback to populate the taxonomy.</div>`;
  }
  const maxVal = Math.max(1, ...entries.map(([, v]) => Number(v) || 0));
  const palette = ["#22d3ee", "#fb923c", "#f43f5e", "#fbbf24", "#818cf8", "#38bdf8", "#10b981", "#94a3b8"];

  return `
    <div class="bar-chart">
      ${entries.map(([code, count], idx) => {
        const num = Number(count) || 0;
        const pct = Math.round((num / maxVal) * 100);
        const color = palette[idx % palette.length];
        return `
          <div class="bar-row bar-row-wide">
            <span class="bar-label" title="${escapeAttr(code)}">${escapeHtml(code)}</span>
            <div class="bar-track"><div class="bar-fill" style="width:${pct}%; background:${color};"></div></div>
            <span class="bar-count">${num}</span>
          </div>`;
      }).join("")}
    </div>`;
}

export function emptyState(iconName, title, subtitle, actionHtml = "") {
  return `
    <div class="empty-state">
      <div style="color:var(--text-muted); opacity:0.65;">${icon(iconName, 34)}</div>
      <h3>${escapeHtml(title)}</h3>
      <p>${escapeHtml(subtitle)}</p>
      ${actionHtml}
    </div>`;
}

export function loadingState(message = "Loading data…") {
  return `
    <div class="loading-state">
      <div class="spinner" aria-hidden="true"></div>
      <p>${escapeHtml(message)}</p>
    </div>`;
}

/* Toast Notifications (safe DOM construction) */
export function showToast(message, type = "info", title = "") {
  const container = document.getElementById("toast-container");
  if (!container) return;

  const toast = document.createElement("div");
  toast.className = `toast toast-${type}`;
  toast.setAttribute("role", type === "error" ? "alert" : "status");

  const iconEl = document.createElement("span");
  iconEl.innerHTML = type === "success"
    ? icon("checkCircle", 16)
    : type === "error"
      ? icon("xCircle", 16)
      : type === "warn"
        ? icon("alert", 16)
        : icon("info", 16);
  iconEl.style.flexShrink = "0";
  iconEl.style.marginTop = "1px";

  const body = document.createElement("div");
  if (title) {
    const t = document.createElement("div");
    t.className = "toast-title";
    t.textContent = title;
    body.appendChild(t);
  }
  const m = document.createElement("div");
  m.className = "toast-msg";
  m.textContent = String(message || "");
  body.appendChild(m);

  toast.appendChild(iconEl);
  toast.appendChild(body);
  container.appendChild(toast);

  const ttl = type === "error" ? 6500 : 3800;
  setTimeout(() => {
    toast.style.opacity = "0";
    toast.style.transition = "opacity 200ms ease";
    setTimeout(() => toast.remove(), 220);
  }, ttl);
}

/* Accessible Confirmation Modal (Promise-based, safe DOM construction) */
export function showConfirmModal({
  title = "Confirm Action",
  message = "Are you sure you want to continue?",
  confirmText = "Confirm",
  cancelText = "Cancel",
  danger = false,
  requireNote = false,
  notePlaceholder = "Optional reason or note…",
} = {}) {
  return new Promise((resolve) => {
    const root = document.getElementById("modal-root");
    if (!root) {
      resolve({ confirmed: false, note: "" });
      return;
    }

    root.innerHTML = "";
    const overlay = document.createElement("div");
    overlay.className = "modal-overlay";

    const dialog = document.createElement("div");
    dialog.className = "modal-dialog";
    dialog.setAttribute("role", "dialog");
    dialog.setAttribute("aria-modal", "true");
    dialog.setAttribute("aria-labelledby", "modal-dialog-title");

    const head = document.createElement("div");
    head.className = "modal-head";
    const h = document.createElement("h3");
    h.className = "modal-title";
    h.id = "modal-dialog-title";
    h.textContent = title;
    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "icon-btn";
    closeBtn.setAttribute("aria-label", "Close dialog");
    closeBtn.innerHTML = icon("x", 16);
    head.appendChild(h);
    head.appendChild(closeBtn);

    const body = document.createElement("div");
    body.className = "modal-body";
    const p = document.createElement("p");
    p.style.margin = "0";
    p.textContent = message;
    body.appendChild(p);

    let noteInput = null;
    if (requireNote) {
      const label = document.createElement("label");
      label.className = "form-label mt-12";
      label.textContent = "Analyst Note";
      noteInput = document.createElement("input");
      noteInput.type = "text";
      noteInput.className = "input mt-12";
      noteInput.style.marginTop = "6px";
      noteInput.placeholder = notePlaceholder;
      body.appendChild(label);
      body.appendChild(noteInput);
    }

    const foot = document.createElement("div");
    foot.className = "modal-foot";
    const cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.className = "btn btn-ghost";
    cancelBtn.textContent = cancelText;
    const confirmBtn = document.createElement("button");
    confirmBtn.type = "button";
    confirmBtn.className = danger ? "btn btn-danger" : "btn btn-primary";
    confirmBtn.textContent = confirmText;
    foot.appendChild(cancelBtn);
    foot.appendChild(confirmBtn);

    dialog.appendChild(head);
    dialog.appendChild(body);
    dialog.appendChild(foot);
    overlay.appendChild(dialog);
    root.appendChild(overlay);

    const cleanup = (result) => {
      document.removeEventListener("keydown", onKey);
      root.innerHTML = "";
      resolve(result);
    };

    const onKey = (e) => {
      if (e.key === "Escape") cleanup({ confirmed: false, note: "" });
    };
    document.addEventListener("keydown", onKey);

    closeBtn.addEventListener("click", () => cleanup({ confirmed: false, note: "" }));
    cancelBtn.addEventListener("click", () => cleanup({ confirmed: false, note: "" }));
    overlay.addEventListener("click", (e) => {
      if (e.target === overlay) cleanup({ confirmed: false, note: "" });
    });
    confirmBtn.addEventListener("click", () => {
      cleanup({ confirmed: true, note: noteInput ? noteInput.value.trim() : "" });
    });

    confirmBtn.focus();
  });
}

export async function copyToClipboard(text, label = "Snippet") {
  try {
    await navigator.clipboard.writeText(String(text || ""));
    showToast(`${label} copied to clipboard.`, "success");
  } catch {
    const ta = document.createElement("textarea");
    ta.value = String(text || "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      showToast(`${label} copied to clipboard.`, "success");
    } catch {
      showToast("Could not copy automatically. Please select and copy manually.", "warn");
    }
    ta.remove();
  }
}
