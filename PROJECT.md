# Project: CyberGuard Multi-Agent AI

## Architecture
A strictly **defensive**, local-first, single-app Cybersecurity Multi-Agent AI platform built with **Python 3.12 + FastAPI + Uvicorn + Pydantic v2 + SQLite 3 (WAL + FTS5)** and a zero-build **vanilla HTML5/CSS3/ES-modules SPA** served on `http://127.0.0.1:8000`.

```text
Operator (Web UI SPA / CLI / REST API)
  └─> FastAPI Backend (app/main.py, SSE via Starlette StreamingResponse)
        └─> CyberOrchestrator (max_steps, wall-clock timeout, kill switch, state machine)
              ├─> ScopeGuard & EgressGateway (Risk Tiers 0–4, SSRF DNS pin, HMAC CapabilityToken, HITL, hash-chained audit_log.jsonl)
              ├─> Sanitizer (CaMeL untrusted-data isolation, nonce XML spotlighting, zero-width/script stripping)
              ├─> 1. OsAgent           (local OS posture, permissions, listening sockets, env/config hygiene)
              ├─> 2. NetworkAgent      (wildcard/risky ports, firewall/config rules, DNS/SSRF checks, log metadata)
              ├─> 3. AppSecAgent       (AST/pattern static analysis, redacted secrets, dependency lockfile audit)
              ├─> 4. WebAppSecAgent    (HTTP security headers, CORS/cookie posture, TLS expiry/chain, passive inspection)
              ├─> 5. SafeValidatorAgent(non-destructive re-check: confirmed | false_positive | inconclusive_blocked)
              ├─> 6. ReporterAgent     (risk scoring, deduplication, executive summary, draft-only remediation plans)
              └─> 7. CriticAgent       (8-code mistake taxonomy, Reflexion, anti-poisoning quarantine, bounded self-learning)
                    └─> LearningEngine (SQLite memory.db WAL+FTS5, mistakes.jsonl, learned_rules.json, regression_cases/, prompts/manifest.json)
```

### Design Invariants & Safety Guardrails
1. **Strictly defensive only:** No exploits, weaponized scanners/fuzzers, brute-force, DoS, malware, credential harvesting, `eval`/`exec`, `shell=True`, pickle/`trust_remote_code`, or auto-applied remediation.
2. **Offline-first (`TIER_0_OFFLINE` default):** Zero external dependencies to start, scan, learn, or test. Built-in deterministic/heuristic engine runs with no Ollama/API key required.
3. **Fail-closed Policy Gate:** Malformed `scope.json` or `egress_allowlist.json` denies external access with explicit error logging. Denied egress never retries and degrades cleanly to `UNVERIFIED_OFFLINE`.
4. **No legacy prototype bugs:** `max_steps` enforced; `enabled: false` rules filtered out; empty HTTP headers skip header rules (log `telemetry_gap`); blocked checks emit `inconclusive_blocked` (never `false_positive`); errors logged explicitly (never silently swallowed); no deprecated `gpt-4o-mini` defaults; raw lessons never injected unsanitized into system prompts.
5. **Bounded, weight-free self-learning:** Declarative JSON rules ONLY (closed 5-value `match_type` enum), atomic writes (`tmp -> fsync -> os.replace`), confidence hysteresis (`hits >= 3`, delta cap `±0.10..0.15`, bounds `[0.30, 0.98]`), untrusted-external quarantine queue, monotonic safety floor (cannot auto-disable `HIGH`/`CRITICAL` rules), regression replay gate, instant rollback.

## Feature Inventory
Every feature is assigned to a milestone (none unassigned).

| # | Feature | Description | Milestone | Source |
|---|---------|-------------|-----------|--------|
| F1 | Project Config & Repo Hygiene | `.gitignore`, `requirements.txt`, `pyproject.toml`, `app/config.py`, `app/schemas.py` | M1 | Survey 3 |
| F2 | SQLite WAL + FTS5 Store | `app/db.py`: `scans`, `episodes`, `findings`, `feedback`, `rule_stats`, `quarantine`, `agent_events`, `approvals`, FTS5 exact-token search | M1 | Survey 1, 2, 3 |
| F3 | ScopeGuard & EgressGateway | Risk Tiers 0–4, `scope.json` & `egress_allowlist.json` (fail-closed), DNS-pinned SSRF guard (IPv4-mapped IPv6 unwrap, IMDS/RFC1918 block, no redirects), HMAC `CapabilityToken` + revocation, token-bucket rate limiter | M1 | Survey 1, 2 |
| F4 | Hash-Chained Audit Log | Append-only `data/audit_log.jsonl` with SHA-256 `prev_hash`/`entry_hash` chain and chain verifier | M1 | Survey 1, 2 |
| F5 | Untrusted Data Sanitizer | CaMeL nonce XML delimiters (`<untrusted_data nonce="...">`), control/bidi/zero-width/script stripping, fake-closing-tag escape, injection detection flag | M1 | Survey 1, 2 |
| F6 | Local-First LLM Provider | Deterministic offline engine default + loopback Ollama adapter (`127.0.0.1:11434`, `format: "json"`, `temperature: 0.0`, 60–120s timeout, `<think>` stripping) + opt-in OpenAI-compatible adapter via stdlib `urllib.request` | M1 | Survey 1, 2, 3 |
| F7 | Versioned Prompts Library | `prompts/<role>/v1.0.0.md` + SHA-256 `prompts/manifest.json` (R1–R8 defensive prompts, no unsafe content) | M1 | Survey 2 |
| F8 | Self-Learning Engine | `mistakes.jsonl` (8-code taxonomy), declarative `learned_rules.json` (5-enum `match_type`, atomic write, rollback), `learned_lessons.json` (bounded, sanitized), anti-poisoning quarantine queue, confidence hysteresis, `regression_cases/` replay | M1 | Survey 1, 2 |
| F9 | OS Security Agent | Read-only local OS posture checks (platform/kernel, listening sockets, wildcard binds, env/file permission hygiene, sensitive dotfiles) | M2 | Survey 1, 3 |
| F10 | Network Security Agent | Wildcard/risky port rules, firewall/config text analysis, DNS/SSRF boundary validation, log metadata analysis | M2 | Survey 1, 3 |
| F11 | AppSec Agent | Safe read-only static code/AST/pattern analysis, redacted hardcoded secrets detection, dependency lockfile parsing (`requirements.txt`, `package.json`), supply-chain hygiene checks | M2 | Survey 1, 3 |
| F12 | Web AppSec Agent | Passive HTTP security header audit (`HSTS`, `CSP`, `XFO`, `XCTO`, CORS, cookies), TLS cert expiry/chain check (`ssl`/`cryptography`), OWASP Top 10 defensive checklist, empty-header telemetry gap guard | M2 | Survey 1, 2, 3 |
| F13 | SafeValidator Agent | Non-destructive re-verification emitting `confirmed`, `false_positive`, or `inconclusive_blocked` (never marking blocked as safe) | M2 | Survey 1, 2 |
| F14 | Reporter & Remediation Advisor | Risk scoring, deduplication, executive summary, **draft-only** remediation playbooks (config/header/firewall snippets, verification steps, rollback notes), JSON/Markdown report export | M2 | Survey 1, 2 |
| F15 | Critic / Self-Learning Agent | Post-run reflection emitting `MistakeRecord` entries, updating `rule_stats`, tuning confidence with hysteresis, proposing declarative rules/lessons (quarantining untrusted runs) | M2 | Survey 1, 2 |
| F16 | CyberOrchestrator & CLI | Multi-agent supervisor enforcing `max_steps`, wall-clock timeout, kill switch, SSE event broadcasting, headless CLI (`app/cli.py`), single launcher (`run.py`) | M2 | Survey 1, 2, 3 |
| F17 | FastAPI REST + SSE Backend | `app/main.py` + `app/api/*`: scans, SSE stream, findings + feedback, rules + rollback, learning/episodes/mistakes/lessons/quarantine, approvals + revoke-all, audit + verify, config (scope/egress), models, health, report export | M2 | Survey 1, 3 |
| F18 | Command-Center Web UI SPA | Responsive dark SOC dashboard (`app/static/*`): Overview KPIs, Scan Launcher, Live Agent Trace (SSE), Findings & Remediation + Feedback buttons, HITL Approval Cards, Self-Learning Memory/Rules/Quarantine Console, Audit Log Verifier, Scope/Egress/Model Settings, Report Export | M3 | Survey 1, 3 |
| F19 | Documentation & Packaging | Comprehensive `README.md` (overview, architecture, agents, self-learning, install/run on Linux/macOS/Windows PS 5.1+, CLI/UI, Ollama, Docker, env vars, testing, troubleshooting, governance mapping, license), hardened `Dockerfile`, `docker-compose.yml` | M4 | Survey 1, 2, 3 |
| F20 | E2E Verification Suite | Automated opaque-box + integration tests covering API, CLI, all 4 domains, self-learning loop, anti-poisoning, SSRF/audit guardrails, and live server smoke test | E2E | Dual Track |

## Milestones
| # | Name | Scope | Dependencies | Status |
|---|------|-------|-------------|--------|
| M1 | Foundation, Safety Core & Self-Learning Engine | F1–F8 (`app/config.py`, `app/schemas.py`, `app/db.py`, `app/security/*`, `app/engine/learning.py`, `app/engine/llm_provider.py`, `prompts/*`, `data/` defaults, unit tests) | none | DONE |
| M2 | Defensive Agents, Orchestrator, FastAPI API & CLI | F9–F17 (`app/engine/agents/*`, `app/engine/orchestrator.py`, `app/api/*`, `app/main.py`, `app/cli.py`, `run.py`, unit/integration tests) | M1 | DONE |
| M3 | Command-Center Web UI SPA | F18 (`app/static/index.html`, `app/static/styles.css`, `app/static/js/*`) | M2 interface contracts (can run parallel with M2) | DONE |
| M4 | README, Docker & Final Smoke Verification | F19–F20 (`README.md`, `Dockerfile`, `docker-compose.yml`, full E2E + live smoke verification) | M2, M3 | DONE |

## Interface Contracts

### REST API Endpoints (`app/api/*`, prefixed `/api`)
- `GET /api/health` → `{ status, version, db_ok, ollama_available, active_provider, rules_count, episodes_count, prompt_manifest_ok, capabilities: { nmap, openssl, cryptography, dnspython } }`
- `POST /api/scans` body `{ target, mode, domains[], target_path?, config_text?, log_text?, headers_text?, allow_intel?, llm_model?, max_steps? }` → `{ run_id, status, created_at }`
- `GET /api/scans` → `{ scans: [...] }`
- `GET /api/scans/{run_id}` → full scan record + `summary`, `agent_events[]`, `findings[]`, `remediation_plans[]`, `risk_score`
- `POST /api/scans/{run_id}/abort` → `{ run_id, status: "ABORTED" }`
- `GET /api/scans/{run_id}/stream` → `text/event-stream` SSE events (`stage_start`, `stage_complete`, `finding`, `approval_required`, `learning_update`, `scan_complete`, `error`)
- `GET /api/scans/{run_id}/export?format=json|markdown` → downloadable report
- `GET /api/findings?scan_id=&domain=&severity=&verdict=&q=` → `{ findings: [...] }`
- `POST /api/findings/{finding_id}/feedback` body `{ verdict: "confirmed"|"false_positive"|"accepted_risk", note? }` → updates finding, `rule_stats`, logs `MistakeRecord`, triggers learning review
- `GET /api/rules` → `{ rules: [...], version }`
- `PATCH /api/rules/{rule_id}` body `{ enabled?, confidence?, note? }` → atomic update (requires explicit `human_approved: true` to disable `HIGH`/`CRITICAL`)
- `POST /api/rules/{rule_id}/rollback` → restores previous version
- `GET /api/learning/summary` → `{ total_episodes, total_mistakes, total_lessons, pending_quarantine, total_feedback, regression_cases, avg_confidence, precision_estimate, mistake_breakdown }`
- `GET /api/learning/episodes?limit=&q=` → FTS5-searchable episodes
- `GET /api/learning/mistakes?limit=` → recent `MistakeRecord` entries
- `GET /api/learning/lessons` → active bounded `learned_lessons.json`
- `GET /api/learning/quarantine` → pending quarantined proposals
- `POST /api/learning/quarantine/{item_id}/decision` body `{ decision: "approve"|"reject", note? }`
- `POST /api/learning/replay` → runs `regression_cases/` against current rules & returns `{ passed, total, failures[] }`
- `GET /api/approvals/pending` → pending raw machine-derived HITL approval cards
- `POST /api/approvals/{request_id}/decision` body `{ decision: "approve"|"deny" }`
- `POST /api/tokens/revoke-all` → revokes all active HMAC `CapabilityToken`s
- `GET /api/audit?limit=` → recent entries from `audit_log.jsonl`
- `GET /api/audit/verify` → `{ valid: bool, total_entries, broken_at_index? }`
- `GET /api/config/scope`, `PUT /api/config/scope`
- `GET /api/config/egress`, `PUT /api/config/egress`
- `GET /api/models` → `{ active_provider, active_model, ollama_url, ollama_models[], modes: ["offline", "ollama", "openai_compat"] }`
- `PUT /api/models/config` body `{ provider, model, base_url?, timeout_sec? }`

### Key Enums & Data Shapes
- `RiskTier`: `TIER_0_OFFLINE`, `TIER_1_INTEL`, `TIER_2_PASSIVE`, `TIER_3_ACTIVE`, `TIER_4_BLOCKED`
- `RunStatus`: `QUEUED`, `RUNNING`, `AWAITING_HITL`, `COMPLETED`, `DEGRADED_OFFLINE`, `HALTED_BUDGET`, `ABORTED`, `FAILED`
- `Domain`: `os`, `network`, `app`, `webapp`
- `Severity`: `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`
- `ValidationVerdict`: `pending`, `confirmed`, `false_positive`, `inconclusive_blocked`, `unverified_offline`
- `ProvenanceTag`: `TRUSTED_INTERNAL`, `VERIFIED_FEED`, `UNTRUSTED_EXTERNAL`
- `MatchType` (closed declarative enum): `listening_port_wildcard`, `risky_port`, `missing_header`, `tls_days_remaining_lt`, `header_value_regex_bounded`
- `MistakeCode`: `FALSE_POSITIVE_RULE`, `FALSE_NEGATIVE_MISS`, `TOOL_SCHEMA_ERROR`, `SCOPE_OR_POLICY_MISREAD`, `HALLUCINATED_IOC_OR_CVE`, `EGRESS_DENIED_DEGRADED`, `INJECTION_SUSPECTED`, `LATENCY_OR_BUDGET_LOOP`

## Code Layout
```text
Cyber-AI-Local-model/
├── LICENSE
├── README.md
├── PROJECT.md
├── .gitignore
├── pyproject.toml
├── requirements.txt
├── run.py
├── Dockerfile
├── docker-compose.yml
├── prompts/
│   ├── manifest.json
│   └── <role>/v1.0.0.md
├── data/                       # Runtime state (gitignored except optional seeds created by app)
├── app/
│   ├── __init__.py
│   ├── config.py
│   ├── schemas.py
│   ├── db.py
│   ├── main.py
│   ├── cli.py
│   ├── security/
│   │   ├── __init__.py
│   │   ├── audit_log.py
│   │   ├── sanitizer.py
│   │   ├── scope_guard.py
│   │   └── egress_gateway.py
│   ├── engine/
│   │   ├── __init__.py
│   │   ├── llm_provider.py
│   │   ├── learning.py
│   │   ├── orchestrator.py
│   │   └── agents/
│   │       ├── __init__.py
│   │       ├── base.py
│   │       ├── os_agent.py
│   │       ├── network_agent.py
│   │       ├── app_agent.py
│   │       ├── web_agent.py
│   │       ├── validator_agent.py
│   │       ├── reporter_agent.py
│   │       └── critic_agent.py
│   ├── api/
│   │   ├── __init__.py
│   │   ├── health.py
│   │   ├── scans.py
│   │   ├── findings.py
│   │   ├── rules.py
│   │   ├── learning.py
│   │   ├── approvals.py
│   │   ├── audit.py
│   │   ├── config_api.py
│   │   └── models.py
│   └── static/
│       ├── index.html
│       ├── styles.css
│       └── js/
│           ├── api.js
│           ├── components.js
│           ├── views.js
│           └── app.js
└── tests/
    ├── test_security.py
    ├── test_learning.py
    ├── test_llm_provider.py
    ├── test_agents.py
    ├── test_api.py
    └── test_e2e_smoke.py
```

## Verification Standard
- All Python tests runnable zero-install via `python3 -m unittest discover -s tests -v`.
- `ruff` check clean (or documented if minor style).
- Live smoke test of `uvicorn` serving `/api/health`, running a real local defensive scan across all 4 domains, checking SSE/findings/feedback/learning/audit-verify, and verifying `GET /` serves the SPA cleanly.
