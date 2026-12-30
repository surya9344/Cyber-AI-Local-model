/**
 * CyberGuard Multi-Agent AI — REST & SSE API Client
 * Matches PROJECT.md Interface Contracts exactly.
 */

export class ApiError extends Error {
  constructor(message, status = 0, payload = null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.payload = payload;
  }
}

function buildQuery(params = {}) {
  const qs = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && String(value).trim() !== "") {
      qs.set(key, String(value));
    }
  }
  const encoded = qs.toString();
  return encoded ? `?${encoded}` : "";
}

async function request(path, options = {}) {
  const { method = "GET", body, headers = {}, timeoutMs = 20000 } = options;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  const reqHeaders = {
    Accept: "application/json",
    ...headers,
  };
  const init = {
    method,
    headers: reqHeaders,
    signal: controller.signal,
  };

  if (body !== undefined) {
    reqHeaders["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }

  try {
    const res = await fetch(path, init);
    const contentType = res.headers.get("content-type") || "";
    let data = null;

    if (contentType.includes("application/json")) {
      data = await res.json().catch(() => null);
    } else {
      const text = await res.text().catch(() => "");
      data = text ? { message: text } : null;
    }

    if (!res.ok) {
      let detail = `HTTP ${res.status} ${res.statusText}`;
      if (data) {
        if (typeof data.detail === "string") {
          detail = data.detail;
        } else if (Array.isArray(data.detail)) {
          detail = data.detail.map((d) => d.msg || JSON.stringify(d)).join("; ");
        } else if (typeof data.message === "string") {
          detail = data.message;
        } else if (typeof data.error === "string") {
          detail = data.error;
        }
      }
      throw new ApiError(detail, res.status, data);
    }

    return data;
  } catch (err) {
    if (err instanceof ApiError) throw err;
    if (err.name === "AbortError") {
      throw new ApiError(`Request timed out after ${Math.round(timeoutMs / 1000)}s`, 408);
    }
    throw new ApiError(err.message || "Network error contacting CyberGuard API", 0);
  } finally {
    clearTimeout(timer);
  }
}

export const api = {
  /* Health & Capabilities */
  health() {
    return request("/api/health", { timeoutMs: 8000 });
  },

  /* Scans & Live Trace */
  createScan(payload) {
    return request("/api/scans", { method: "POST", body: payload, timeoutMs: 30000 });
  },
  listScans() {
    return request("/api/scans");
  },
  getScan(runId) {
    return request(`/api/scans/${encodeURIComponent(runId)}`);
  },
  abortScan(runId) {
    return request(`/api/scans/${encodeURIComponent(runId)}/abort`, { method: "POST" });
  },
  streamScanUrl(runId) {
    return `/api/scans/${encodeURIComponent(runId)}/stream`;
  },
  exportScanUrl(runId, format = "json") {
    return `/api/scans/${encodeURIComponent(runId)}/export${buildQuery({ format })}`;
  },
  async exportScan(runId, format = "json") {
    const url = this.exportScanUrl(runId, format);
    const res = await fetch(url);
    if (!res.ok) {
      throw new ApiError(`Export failed: HTTP ${res.status}`, res.status);
    }
    const blob = await res.blob();
    const ext = format === "markdown" ? "md" : "json";
    const safeId = String(runId).replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 48);
    const filename = `cyberguard-report-${safeId}.${ext}`;
    const objectUrl = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = objectUrl;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1500);
    return filename;
  },

  /* Findings & Analyst Feedback */
  listFindings(params = {}) {
    return request(`/api/findings${buildQuery(params)}`);
  },
  submitFindingFeedback(findingId, payload) {
    return request(`/api/findings/${encodeURIComponent(findingId)}/feedback`, {
      method: "POST",
      body: payload,
    });
  },

  /* Learned Declarative Rules */
  listRules() {
    return request("/api/rules");
  },
  updateRule(ruleId, payload) {
    return request(`/api/rules/${encodeURIComponent(ruleId)}`, {
      method: "PATCH",
      body: payload,
    });
  },
  rollbackRule(ruleId) {
    return request(`/api/rules/${encodeURIComponent(ruleId)}/rollback`, {
      method: "POST",
    });
  },

  /* Self-Learning Engine */
  learningSummary() {
    return request("/api/learning/summary");
  },
  learningEpisodes(params = {}) {
    return request(`/api/learning/episodes${buildQuery(params)}`);
  },
  learningMistakes(limit = 50) {
    return request(`/api/learning/mistakes${buildQuery({ limit })}`);
  },
  learningLessons() {
    return request("/api/learning/lessons");
  },
  learningQuarantine() {
    return request("/api/learning/quarantine");
  },
  decideQuarantine(itemId, payload) {
    return request(`/api/learning/quarantine/${encodeURIComponent(itemId)}/decision`, {
      method: "POST",
      body: payload,
    });
  },
  runReplay() {
    return request("/api/learning/replay", { method: "POST", timeoutMs: 45000 });
  },

  /* HITL Approvals & Capability Tokens */
  pendingApprovals() {
    return request("/api/approvals/pending");
  },
  decideApproval(requestId, payload) {
    return request(`/api/approvals/${encodeURIComponent(requestId)}/decision`, {
      method: "POST",
      body: payload,
    });
  },
  revokeAllTokens() {
    return request("/api/tokens/revoke-all", { method: "POST" });
  },

  /* Hash-Chained Audit Log */
  listAudit(limit = 100) {
    return request(`/api/audit${buildQuery({ limit })}`);
  },
  verifyAudit() {
    return request("/api/audit/verify");
  },

  /* Scope & Egress Policy Config */
  getScopeConfig() {
    return request("/api/config/scope");
  },
  updateScopeConfig(payload) {
    return request("/api/config/scope", { method: "PUT", body: payload });
  },
  getEgressConfig() {
    return request("/api/config/egress");
  },
  updateEgressConfig(payload) {
    return request("/api/config/egress", { method: "PUT", body: payload });
  },

  /* Models & Provider Settings */
  getModels() {
    return request("/api/models");
  },
  updateModelsConfig(payload) {
    return request("/api/models/config", { method: "PUT", body: payload });
  },
};
