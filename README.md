# CyberGuard Multi-Agent AI

[![CI](https://github.com/surya9344/Cyber-AI-Local-model/actions/workflows/ci.yml/badge.svg)](https://github.com/surya9344/Cyber-AI-Local-model/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/surya9344/Cyber-AI-Local-model)](https://github.com/surya9344/Cyber-AI-Local-model/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://www.python.org/)
[![Mode: Offline-First](https://img.shields.io/badge/Mode-Offline--First-success.svg)](#key-features)
[![Security: Defensive Only](https://img.shields.io/badge/Security-Defensive%20Only-brightgreen.svg)](SECURITY.md)

**Strictly defensive, local-first, self-learning multi-agent cybersecurity platform** — packaged as a single-command Web Command Center and headless CLI for auditing **OS**, **Network**, **Application (AppSec)**, and **Web Application (WebAppSec)** security posture.

> **Offline by Default · Zero GPU Required · Zero External CDN Dependencies · Bounded Self-Learning · MIT License**

<p align="center">
  <img src="assets/cyberguard-demo.gif" alt="CyberGuard Multi-Agent AI — Dark SOC Command Center Demo" width="100%" />
</p>

<table>
  <tr>
    <td align="center" width="50%">
      <img src="assets/screenshot-command-center.png" alt="CyberGuard Command Center Overview" width="100%" /><br />
      <sub><strong>Command Center</strong> — Risk posture, runtime badges, and severity breakdown</sub>
    </td>
    <td align="center" width="50%">
      <img src="assets/screenshot-findings.png" alt="CyberGuard Findings and Remediation" width="100%" /><br />
      <sub><strong>Findings &amp; Remediation</strong> — Verified findings, confidence scores &amp; live self-learning updates</sub>
    </td>
  </tr>
</table>

---

## ⚠️ Defensive & Authorized Use Notice

CyberGuard Multi-Agent AI is built **strictly for defensive security auditing, posture hardening, education, and authorized testing** on systems, codebases, configurations, and assets that **you own or have explicit written authorization to assess**.

By design, this platform **does not** contain and **refuses** to perform:
- Exploits, payloads, weaponized scanners/fuzzers, brute-force, DoS/flooding, credential harvesting, or lateral movement
- Arbitrary code execution (`eval`/`exec`, `shell=True`, unsafe `pickle` / `trust_remote_code`)
- Automatic modification of production systems (all remediation playbooks are **draft-only** and require human change approval)
- Unapproved external network calls (default execution mode is **`TIER_0_OFFLINE`** with a fail-closed egress allowlist and SSRF protection)

Always follow responsible disclosure practices and applicable laws in your jurisdiction.

---

## What's New in v3.0.0

- **Standalone Offline AI Model (`v3.0.0`)** — Upgraded `StandaloneCyberModel` (`app/engine/standalone_model.py`, `app/engine/trainer.py`) to **Laplace-smoothed Complement Naive Bayes** (`alpha=1.0`, Rennie et al. 2003) using pure stdlib Python with zero external dependencies, zero JSON schema breaking changes, and full backward compatibility with v1.0.0 and v2.0.0 JSON model snapshots.
- **Expanded 1,040-Example Defensive Corpus** — Merged 400 new strictly defensive examples across **OS**, **Network**, **AppSec**, and **WebAppSec** into `app/data/training_corpus.json` (`1040` total: `828` train / `212` held-out eval, `0` duplicate IDs, `0` duplicate normalized texts, `147` unique categories).
- **Stronger Held-Out Accuracy** — On the leak-free 212-example held-out eval split (`trained_on="train_split_only"`), `domain_accuracy` rose to **`0.9292`** (v2.0.0: `0.9167`), `finding_recall` rose to **`0.9756`** (v2.0.0: `0.95`), and `severity_accuracy` jumped to **`0.6226`** (v2.0.0: `0.5303`, **+0.0923**), with `os` `domain_accuracy=1.0` and `webapp` `severity_accuracy=0.7547`.
- **One-Click Windows `.exe` Installer & Portable ZIP** — Added native Windows packaging (`packaging/windows/launcher.py`, `packaging/windows/cyberguard.spec`, `packaging/windows/installer.iss`) and automated GitHub Actions release workflow (`.github/workflows/build-windows-exe.yml`) producing `CyberGuard-Setup-3.0.0.exe` (per-user installer, no admin rights required) and `CyberGuard-Windows-Portable.zip`.
- **Zero Ollama / Zero API Keys / Zero `pickle`** — Runs 100% offline using atomic pure-JSON model weights (`app/data/pretrained_model.json`), with incremental `learn_example()` self-learning and optional local Ollama / OpenAI-compatible enhancement.

---

## Key Features

- **Unified 4-Domain Security Auditing** — One app covers **OS**, **Network**, **AppSec** (AST/pattern static analysis, redacted secrets, dependency hygiene), and **WebAppSec** (HTTP security headers, CORS/cookies, TLS expiry/chain).
- **8-Role Multi-Agent Pipeline** — Coordinated by `CyberOrchestrator` with step budgets (`max_steps`), wall-clock timeouts, an emergency abort kill-switch, and real-time Server-Sent Events (SSE) tracing.
- **Bounded, Weight-Free Self-Learning Engine** — Learns from every execution and analyst feedback using SQLite (WAL + FTS5) episodic memory, an 8-code mistake taxonomy (`mistakes.jsonl`), declarative JSON rules (closed 5-enum `match_type`), confidence hysteresis, anti-poisoning quarantine, regression replay, and instant rule rollback.
- **Offline-First & Local LLM Optional** — Works out of the box with zero GPU, zero API keys, and zero Ollama using its built-in deterministic/heuristic engine. Optionally connect a local **Ollama** (`127.0.0.1:11434`) or OpenAI-compatible server (LM Studio / llama.cpp / vLLM).
- **Zero-Build Command-Center Web UI** — Responsive dark SOC dashboard (`HTML5/CSS3/ES modules`) served directly by FastAPI with strict CSP, inline SVGs, live SSE trace + automatic polling fallback, expandable findings with draft-only remediation, HITL approval cards, self-learning console, audit chain verifier, and JSON/Markdown report exports.
- **Headless CLI** — Scriptable CI/CD and terminal workflow (`python3 -m app.cli`) with JSON output, Markdown export, regression replay, and audit hash-chain verification.
- **Hardened Security Core** — Risk Tiers `0–4`, fail-closed `ScopeGuard` & `EgressGateway`, DNS-pinned SSRF protection (including IPv4-mapped IPv6 unwrap), HMAC-SHA256 `CapabilityToken`s with instant revocation, CaMeL nonce XML spotlighting for untrusted inputs, and an append-only SHA-256 hash-chained audit log.

---

## Architecture

```text
Operator (Command-Center Web UI SPA / Headless CLI / REST API)
  └─> FastAPI Backend (app/main.py — defensive headers, CSP, SSE StreamingResponse)
        └─> CyberOrchestrator (max_steps, wall-clock timeout, abort kill-switch, SSE bus)
              ├─> Policy Gate & Safety Core
              │     ├─> ScopeGuard      (Risk Tiers 0–4, fail-closed scope.json, HITL gates)
              │     ├─> EgressGateway   (fail-closed egress_allowlist.json, SSRF DNS pin,
              │     │                    IPv4-mapped IPv6 unwrap, no redirects, HMAC tokens)
              │     ├─> Sanitizer       (CaMeL nonce XML spotlighting, zero-width/bidi/script
              │     │                    stripping, fake-closing-tag escape, injection flagging)
              │     └─> AuditLog        (append-only SHA-256 hash-chained data/audit_log.jsonl)
              ├─> Multi-Agent Pipeline
              │     ├─> 1. OsAgent           (OS posture, env hygiene, perms, listening sockets)
              │     ├─> 2. NetworkAgent      (risky/wildcard rules, config & log metadata checks)
              │     ├─> 3. AppSecAgent       (read-only AST, redacted secrets, lockfile hygiene)
              │     ├─> 4. WebAppSecAgent    (HTTP headers, CORS/cookies, TLS, telemetry guard)
              │     ├─> 5. SafeValidatorAgent(non-destructive: confirmed | fp | inconclusive_blocked)
              │     ├─> 6. ReporterAgent     (dedup, 0–100 risk score, draft-only playbooks, MD/JSON)
              │     └─> 7. CriticAgent       (8-code mistakes, hysteresis, quarantine, FTS5 episode)
              └─> Self-Learning Engine (app/engine/learning.py)
                    ├─> data/memory.db           (SQLite WAL + FTS5 episodic memory & state)
                    ├─> data/mistakes.jsonl      (structured 8-code MistakeRecord log)
                    ├─> data/learned_rules.json  (declarative 5-enum rules + rule_history rollback)
                    ├─> data/learned_lessons.json(bounded, sanitized operator/critic lessons)
                    ├─> data/regression_cases/   (replay suite preventing rule regressions)
                    └─> prompts/manifest.json    (Git-versioned SHA-256 verified role prompts)
```

---

## Multi-Agent Roster

CyberGuard combines **8 versioned prompt roles** (`prompts/manifest.json`) across **7 runtime agent modules** plus the **CyberOrchestrator** supervisor:

| # | Agent / Role | Module | Prompt Role (`prompts/`) | Responsibilities |
|---|---|---|---|---|
| 1 | **CyberOrchestrator** | `app/engine/orchestrator.py` | `orchestrator/v1.0.0.md` | Enforces `max_steps` (`HALTED_BUDGET`), wall-clock timeout, abort kill-switch (`ABORTED`), persists `agent_events`, and broadcasts live SSE updates. |
| 2 | **OsAgent** | `app/engine/agents/os_agent.py` | `recon/v1.0.0.md` | Read-only local OS posture: platform/kernel metadata, env-key hygiene (never leaks secret values), sensitive file permissions, and Linux `/proc/net/tcp{,6}` socket discovery. |
| 3 | **NetworkAgent** | `app/engine/agents/network_agent.py` | `recon/v1.0.0.md` | Evaluates active declarative rules, analyzes firewall/config text for wildcard or risky ports, checks SSRF boundaries, and inspects log metadata inside CaMeL `<untrusted_data>` delimiters. |
| 4 | **AppSecAgent** | `app/engine/agents/app_agent.py` | `analyzer/v1.0.0.md` | Read-only Python AST static analysis (no code execution), strictly redacted secret detection, `requirements.txt` & `package.json` dependency hygiene, and config debug/TLS checks. |
| 5 | **WebAppSecAgent** | `app/engine/agents/web_agent.py` | `analyzer/v1.0.0.md` | Parses pasted HTTP headers or passively checks loopback targets via `EgressGateway`; audits `HSTS`, `CSP`, `XFO`, `XCTO`, CORS, cookies, and TLS certs. Empty headers emit a `telemetry_gap` instead of false positives. Requests HITL approval for non-loopback targets. |
| 6 | **SafeValidatorAgent** | `app/engine/agents/validator_agent.py` | `validator/v1.0.0.md` | Non-destructive re-verification emitting `confirmed`, `false_positive`, `inconclusive_blocked`, or `unverified_offline`. Blocked checks are **never** downgraded to `false_positive`. |
| 7 | **ReporterAgent** | `app/engine/agents/reporter_agent.py` | `remediation/v1.0.0.md` | Deduplicates findings, calculates 0–100 risk score and grade (`A`–`F`), generates **draft-only** remediation playbooks (`draft_only=True`, verification & rollback notes), and renders JSON/Markdown reports. |
| 8 | **CriticAgent** | `app/engine/agents/critic_agent.py` | `critic/v1.0.0.md`, `optimizer/v1.0.0.md`, `gatekeeper/v1.0.0.md` | Records every run as an FTS5-searchable episode, updates `rule_stats`, logs `MistakeRecord` entries, tunes rule confidence with hysteresis, and quarantines untrusted/injection-flagged proposals. |

---

## How the Self-Learning Engine Works

CyberGuard improves from every scan and analyst decision **without modifying model weights** and **without executing untrusted code**:

1. **Episodic Memory (SQLite WAL + FTS5)**
   - Every scan persists to `data/memory.db` with `episodes` indexed in `episodes_fts` (`tokenize="unicode61 tokenchars '-_.:/'"`) for fast exact-token search of hosts, rules, IPs, and verdicts.
2. **8-Code Mistake Taxonomy (`data/mistakes.jsonl`)**
   - Every false positive, miss, policy block, or anomaly is recorded using a closed 8-code enum:
     `FALSE_POSITIVE_RULE`, `FALSE_NEGATIVE_MISS`, `TOOL_SCHEMA_ERROR`, `SCOPE_OR_POLICY_MISREAD`, `HALLUCINATED_IOC_OR_CVE`, `EGRESS_DENIED_DEGRADED`, `INJECTION_SUSPECTED`, `LATENCY_OR_BUDGET_LOOP`.
3. **Declarative Rules (`data/learned_rules.json`)**
   - Only declarative JSON rules matching a **closed 5-value `match_type` enum** are allowed:
     - `listening_port_wildcard`
     - `risky_port`
     - `missing_header`
     - `tls_days_remaining_lt`
     - `header_value_regex_bounded` (bounded ≤80 chars, nested-quantifier ReDoS protection)
   - Disabled rules (`"enabled": false`) are filtered out before evaluation.
4. **Confidence Hysteresis & Monotonic Safety Floor**
   - Automatic confidence adjustments require `hits >= 3`, cap per-update delta (`±0.15`), and stay bounded within `[0.30, 0.98]`.
   - `HIGH` and `CRITICAL` rules **cannot** be auto-disabled; disabling them via the API requires explicit `human_approved: true` (otherwise HTTP `403`).
5. **Anti-Poisoning Quarantine Queue**
   - Runs tagged `UNTRUSTED_EXTERNAL` or flagged for prompt injection by the sanitizer cannot auto-promote rules or lessons. Proposed updates are routed to SQLite `quarantine` until an operator explicitly approves or rejects them.
6. **Regression Replay & Instant Rollback**
   - Atomic writes (`tmp -> fsync -> os.replace`) snapshot previous rule versions into `data/rule_history/`, allowing one-click rollback (`POST /api/rules/{rule_id}/rollback`).
   - `data/regression_cases/` holds paired synthetic fixtures; `POST /api/learning/replay` (or `python3 -m app.cli --replay-tests`) verifies that rule changes do not break known detections.
7. **Git-Versioned Prompt Manifest (`prompts/manifest.json`)**
   - Every role prompt is stored in `prompts/<role>/v1.0.0.md` with its SHA-256 hash recorded in `prompts/manifest.json` and verified at startup (`GET /api/health` → `prompt_manifest_ok`).

---

## Standalone Offline Model (v3.0.0)

CyberGuard ships with a pure-Python, zero-external-dependency, **pickle-free** standalone AI model (`StandaloneCyberModel`) serialized atomically as JSON at `app/data/pretrained_model.json`. It requires **zero Ollama, zero API keys, and zero GPU** out of the box, and supports incremental online self-learning via `learn_example()`.

### Architecture & Safety Design
- **Laplace-smoothed Complement Naive Bayes** (`alpha=1.0`, Rennie et al. 2003) with OOV-safe token skipping + **TF-IDF cosine-similarity playbook retrieval** (top-3 similar defensive cases).
- **Label-conditioned severity prediction:** a dedicated `_finding_severity_head` is trained only on `label == "finding"` examples across `critical`, `high`, `medium`, and `low`. Predictions classified as `benign` return `severity="info"` with `severity_confidence=label_confidence`.
- **Backward compatibility:** zero JSON schema breaking changes; loads `v1.0.0` and `v2.0.0` JSON model snapshots gracefully.
- **Zero unsafe primitives:** stdlib Python only — no `pickle`, no `eval`/`exec`, no `shell=True`, no `trust_remote_code`.

### Training Corpus (`app/data/training_corpus.json`, v3.0.0)
- **Total examples:** `1040` (`0` duplicate IDs, `0` duplicate normalized texts, `147` unique categories)
- **By domain:** `os=260`, `network=260`, `appsec=260`, `webapp=260`
- **By label:** `finding=792`, `benign=248`
- **By severity:** `critical=187`, `high=209`, `medium=208`, `low=188`, `info=248`
- **By split:** `train=828` (`207`/domain), `eval=212` (`53`/domain)

### CLI Training & Evaluation
```bash
# Train strictly on split=="train", evaluate on held-out split=="eval", and save pretrained_model.json
python3 -m app.cli train
python3 -m app.cli train --json

# Evaluate app/data/pretrained_model.json against the held-out eval split
python3 -m app.cli eval
python3 -m app.cli eval --json
```

### Verified Held-Out Evaluation Metrics
Evaluated leak-free (`trained_on="train_split_only"`, `model_version=3.0.0`, `corpus_version=3.0.0`, `alpha=1.0`, `train_count=828`, `eval_count=212`):

| Metric | v3.0.0 | v2.0.0 | Delta |
|---|---|---|---|
| `domain_accuracy` | `0.9292` | `0.9167` | `+0.0125` |
| `label_accuracy` | `0.8962` | `0.9015` | `-0.0053` |
| `finding_precision` | `0.8989` | `0.9223` | `-0.0234` |
| `finding_recall` | `0.9756` | `0.95` | `+0.0256` |
| `finding_f1` | `0.9357` | `0.9359` | `-0.0002` |
| `severity_accuracy` | `0.6226` | `0.5303` | **`+0.0923`** |

> **Honest note on modeling choice:** Complement Naive Bayes (`alpha=1.0`, textbook default) cleanly outperformed Multinomial NB on the v3.0.0 corpus across `domain_accuracy` (`0.9009` -> `0.9292`), `label_accuracy` (`0.8915` -> `0.8962`), `finding_f1` (`0.9325` -> `0.9357`), and `severity_accuracy` (`0.5991` -> `0.6226`). On 5-fold CV inside `train` and held-out `eval`, TF-IDF k-NN severity blending slightly reduced held-out `eval` severity accuracy (`0.5896`–`0.5943` vs pure MNB `0.5991`), so it was **not** kept.

#### Per-Domain Held-Out Metrics (`53` eval examples each)
| Domain | `domain_accuracy` | `label_accuracy` | `finding_precision` | `finding_recall` | `finding_f1` | `severity_accuracy` |
|---|---|---|---|---|---|---|
| `appsec` | `0.8491` | `0.9057` | `0.9091` | `0.9756` | `0.9412` | `0.6038` |
| `network` | `0.9623` | `0.8491` | `0.8667` | `0.9512` | `0.907` | `0.6226` |
| `os` | `1.0` | `0.9245` | `0.9302` | `0.9756` | `0.9524` | `0.5094` |
| `webapp` | `0.9057` | `0.9057` | `0.8913` | `1.0` | `0.9425` | `0.7547` |

*(Compared with v2.0.0: `os` `severity_accuracy` rose from `0.3636` to `0.5094`, **+0.1458**; `webapp` `severity_accuracy` rose from `0.6364` to `0.7547`, **+0.1183**.)*

---

## Security & Governance Guardrails

### Risk Tiers (`0–4`)
| Tier | Name | Behavior |
|---|---|---|
| `TIER_0_OFFLINE` | Offline (Default) | Local-only OS/config/AST/log/pasted-header analysis. Zero outbound network access. |
| `TIER_1_INTEL` | Passive Intel | Schema-locked GET/POST lookups strictly to allowlisted feeds (`www.cisa.gov`, `services.nvd.nist.gov`, `api.osv.dev` in default `egress_allowlist.json`). |
| `TIER_2_PASSIVE` | Passive Inspection | Non-destructive header/TLS inspection; external hosts require HITL approval and fail closed when denied. |
| `TIER_3_ACTIVE` | Active (Disabled) | Disabled by default (`allow_tier3_active: false` in `scope.json`). |
| `TIER_4_BLOCKED` | Blocked | Exploits, brute-force, DoS, credential harvesting, lateral movement, and arbitrary external POST — always denied. |

### Core Controls
- **Fail-Closed Policy Gate** — Missing or malformed `data/scope.json` or `data/egress_allowlist.json` denies external actions with explicit error logging and degrades cleanly to `UNVERIFIED_OFFLINE`.
- **SSRF Protection (`EgressGateway`)** — Resolves DNS before connecting, unwraps IPv4-mapped IPv6 (`::ffff:169.254.169.254`), blocks IMDS/RFC1918/link-local/ULA/multicast/reserved ranges, disables HTTP redirects (`_NoRedirectHandler`), and applies per-host token-bucket rate limits.
- **HMAC Capability Tokens** — Outbound requests require short-lived HMAC-SHA256 `CapabilityToken`s verified with `hmac.compare_digest`. An emergency kill-switch (`POST /api/tokens/revoke-all`) invalidates all active tokens immediately.
- **CaMeL Untrusted Data Spotlighting** — `app/security/sanitizer.py` strips control/bidi/zero-width characters, `<script>`/`<style>` tags, and markdown image auto-fetches; escapes fake closing tags; flags prompt-injection patterns; and wraps untrusted text in random ≥128-bit hex nonce `<untrusted_data nonce="...">` delimiters.
- **Hash-Chained Audit Log** — `data/audit_log.jsonl` records security-relevant events in an append-only SHA-256 chain (`GENESIS` → `prev_hash` → `entry_hash`) with recursive secret redaction and instant tamper detection (`GET /api/audit/verify`).
- **HTTP Security Headers** — Every response sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and a strict `Content-Security-Policy` (`default-src 'self'; script-src 'self'; ...; frame-ancestors 'none'; object-src 'none'`).

### OWASP LLM 2026 / Agentic (`ASI01`–`ASI10`) Mapping
| ID | Risk | CyberGuard Mitigation |
|---|---|---|
| `ASI01` | Agent Goal Hijack | CaMeL nonce XML spotlighting, fake-tag escaping, raw lessons never injected unsanitized into system prompts. |
| `ASI02` | Tool Misuse & Exploitation | Closed 5-enum declarative rules, no `shell=True`/`eval`/`exec`, read-only agents, Risk Tier enforcement. |
| `ASI03` | Identity & Privilege Abuse | Short-lived HMAC `CapabilityToken`s, instant revocation endpoint, non-root Docker (`10001:10001`), read-only rootfs. |
| `ASI04` | Agentic Supply Chain | SHA-256 verified `prompts/manifest.json`, zero external CDN assets, minimal pinned dependencies (`requirements.txt`). |
| `ASI05` | Unexpected Code Execution | Zero dynamic code generation or execution; declarative JSON rules only; bounded regexes against ReDoS. |
| `ASI06` | Memory & Context Poisoning | Anti-poisoning quarantine queue for `UNTRUSTED_EXTERNAL` / injection-flagged runs, FTS5 isolation, rule rollback. |
| `ASI07` | Insecure Inter-Agent Comms | Typed Pydantic v2 schemas (`app/schemas.py`), orchestrator-mediated context passing, audit logging. |
| `ASI08` | Cascading Failures | `max_steps` (`HALTED_BUDGET`), wall-clock timeouts, no retry loops on denied egress, abort kill-switch. |
| `ASI09` | Human-Agent Trust Exploitation | Raw machine-derived HITL approval cards, `draft_only=True` remediation, explicit `human_approved` floor for `HIGH`/`CRITICAL` rule disables. |
| `ASI10` | Rogue Agents | Deterministic offline default, fail-closed `scope.json`/`egress_allowlist.json`, tamper-evident SHA-256 audit log chain. |

---

## Prerequisites & Hardware Notes

- **Python:** 3.10+ (3.12 recommended)
- **GPU:** **Not required.** CyberGuard runs 100% offline using its built-in deterministic/heuristic engine.
- **RAM / Disk:** ~256 MB RAM and <50 MB disk for the core app (additional RAM/VRAM only if you optionally run a local Ollama model).
- **Dependencies (`requirements.txt`):** `fastapi`, `uvicorn`, `pydantic`, `dnspython`, `cryptography` (plus stdlib `sqlite3`, `urllib.request`, `ast`, `ssl`, `hmac`, `hashlib`).
- **Optional:**
  - [Ollama](https://ollama.com) for local LLM-assisted reasoning (`127.0.0.1:11434`)
  - Docker + Docker Compose for hardened containerized deployment
  - Node.js 18+ only if you want to run JS syntax verification (`node --check app/static/js/*.js`)

---

## Installation & Run Guide

### Windows `.exe` Installer (One-Click Download)

No Python setup required — download directly from the **[`v3.0.0` GitHub Release](https://github.com/surya9344/Cyber-AI-Local-model/releases/tag/v3.0.0)**:

| Package | File | Notes |
|---|---|---|
| **Installer (Recommended)** | **`CyberGuard-Setup-3.0.0.exe`** | Per-user Inno Setup 6 installer (`PrivilegesRequired=lowest` — no admin rights needed), Start Menu shortcut, optional Desktop shortcut, clean uninstaller. |
| **Portable ZIP** | **`CyberGuard-Windows-Portable.zip`** | Unzip anywhere and run `CyberGuard.exe` directly — no installer required. |

- Stores runtime state cleanly in `%LOCALAPPDATA%\CyberGuard\data` (never writes to `Program Files`).
- Launches the local Web Command Center on `http://127.0.0.1:8000` (auto-picks the next free loopback port if busy) and opens your default browser automatically.
- Also supports `--cli ...` passthrough (e.g., `CyberGuard.exe --cli --target 127.0.0.1 --mode offline`).

> **Windows SmartScreen note:** Because these open-source binaries are currently **unsigned**, Windows SmartScreen may show *"Windows protected your PC"*. Verify you downloaded from the official GitHub Releases page, then click **More info → Run anyway** (or build locally from source below).

#### Build the Windows `.exe` & Installer Locally
On Windows with Python 3.12+ and [Inno Setup 6](https://jrsoftware.org/isinfo.php):

```powershell
python -m pip install -r requirements.txt pyinstaller
pyinstaller --noconfirm packaging/windows/cyberguard.spec
# Outputs dist\CyberGuard\CyberGuard.exe
iscc packaging/windows/installer.iss
# Outputs dist\installer\CyberGuard-Setup-3.0.0.exe
```

### 1. Linux

```bash
git clone https://github.com/surya9344/Cyber-AI-Local-model.git
cd Cyber-AI-Local-model
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python run.py
```

Open **`http://127.0.0.1:8000`** in your browser. Interactive API docs are at **`http://127.0.0.1:8000/docs`**.

### 2. macOS

```bash
git clone https://github.com/surya9344/Cyber-AI-Local-model.git
cd Cyber-AI-Local-model
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python run.py
```

> **Note:** On macOS (and Windows), Linux `/proc/net/tcp{,6}` socket enumeration is unavailable; `OsAgent` degrades cleanly by logging a `telemetry_gap` while continuing all other checks.

### 3. Windows (PowerShell 5.1+)

> Run one command per line — PowerShell 5.1 does not support `&&` / `||` chaining.

```powershell
git clone https://github.com/surya9344/Cyber-AI-Local-model.git
Set-Location Cyber-AI-Local-model
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python run.py
```

If PowerShell blocks script execution, allow local scripts for the current session only:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

---

## Quick Start

### Web Command Center (`http://127.0.0.1:8000`)

```bash
python3 run.py
```

Navigate between the 6 Command-Center views:
1. **Command Center** — Health banner, offline/Ollama status, KPI cards, radial risk gauge, severity breakdown, recent scans, and agent roster.
2. **New Scan & Trace** — Configure target/mode/domains (`os`, `network`, `app`, `webapp`), optional `target_path`, paste firewall/config, logs, or HTTP headers, watch the 8-stage live SSE trace, handle HITL approvals, abort if needed, and export JSON/Markdown reports.
3. **Findings & Remediation** — Filter findings, inspect escaped evidence, view **draft-only** remediation playbooks (with verification & rollback steps), and submit analyst feedback (`confirmed`, `false_positive`, `accepted_risk`).
4. **Self-Learning** — Inspect the 8-code mistake taxonomy chart, manage learned rules (with human-approved safety modal for `HIGH`/`CRITICAL` rules and instant rollback), search FTS5 episodic memory, review the quarantine queue, inspect lessons, and run regression replay.
5. **Security & Audit** — Manage pending HITL approvals, trigger the **Revoke All Tokens** kill-switch, verify the SHA-256 audit log hash chain, and edit `scope.json` / `egress_allowlist.json` with client-side JSON validation.
6. **Models & Settings** — Switch between `offline` (default), `ollama`, and `openai_compat` providers, auto-detect local Ollama models, and configure timeouts.

### Headless CLI (`python3 -m app.cli`)

Run a full 4-domain defensive scan:

```bash
python3 -m app.cli --target 127.0.0.1 --mode local --domains os,network,app,webapp
```

Scan a local codebase and export a Markdown report:

```bash
python3 -m app.cli \
  --target my-service \
  --mode local \
  --domains os,network,app,webapp \
  --target-path ./path/to/app \
  --headers-file ./headers.txt \
  --config-file ./nginx.conf \
  --log-file ./app.log \
  --max-steps 12 \
  --export-md ./report.md
```

Emit full JSON output for CI/CD pipelines:

```bash
python3 -m app.cli --target 127.0.0.1 --mode local --json
```

Run self-learning regression replay or verify the SHA-256 audit chain:

```bash
python3 -m app.cli --replay-tests
python3 -m app.cli --verify-audit
```

Exact CLI flags from `app/cli.py`:
- `--target` (default: `127.0.0.1`)
- `--mode` (`local` | `offline` | `passive` | `full`, default: `local`)
- `--domains` (comma-separated: `os,network,app,webapp`)
- `--target-path` (local path for read-only AppSec static scan)
- `--headers-file` (file containing raw HTTP response headers)
- `--config-file` (firewall/app config file to analyze)
- `--log-file` (log file for defensive anomaly analysis)
- `--max-steps` (override orchestrator `max_steps` budget)
- `--json` (print full scan report as JSON)
- `--export-md` (write Markdown report to file path)
- `--replay-tests` (run self-learning regression replay suite and exit)
- `--verify-audit` (verify SHA-256 audit log chain and exit)

---

## Optional Local LLM Setup

CyberGuard defaults to **`offline`** mode. To add optional local LLM reasoning:

### Option A: Ollama (Recommended Local LLM)

1. Install Ollama from [https://ollama.com](https://ollama.com) and pull a model (for example `qwen3:8b`, `llama3.2:3b`, or `mistral:7b`):
   ```bash
   ollama pull qwen3:8b
   ```
2. Keep Ollama bound to loopback only (`127.0.0.1:11434`, never `0.0.0.0`!).
3. Launch CyberGuard pointing at Ollama:

   **Linux / macOS:**
   ```bash
   CYBERGUARD_LLM_PROVIDER=ollama OLLAMA_HOST=127.0.0.1:11434 CYBERGUARD_OLLAMA_MODEL=qwen3:8b python3 run.py
   ```

   **Windows PowerShell:**
   ```powershell
   $env:CYBERGUARD_LLM_PROVIDER = "ollama"
   $env:OLLAMA_HOST = "127.0.0.1:11434"
   $env:CYBERGUARD_OLLAMA_MODEL = "qwen3:8b"
   python run.py
   ```

Ollama calls use `format: "json"`, `temperature: 0.0`, configurable timeout (`CYBERGUARD_LLM_TIMEOUT_SEC`, default `90s`), and automatic `<think>` block stripping.

### Option B: OpenAI-Compatible Local Server (LM Studio / llama.cpp / vLLM)

```bash
CYBERGUARD_LLM_PROVIDER=openai_compat \
CYBERGUARD_OPENAI_BASE_URL=http://127.0.0.1:1234/v1 \
CYBERGUARD_OPENAI_MODEL=local-model \
OPENAI_COMPAT_API_KEY=not-needed \
python3 run.py
```

You can also switch providers at runtime from the **Models & Settings** page in the Web UI.

---

## Optional Docker / Docker Compose Deployment

The included `Dockerfile` and `docker-compose.yml` are hardened for defensive local deployment:
- `python:3.12-slim` base image, non-root user **`10001:10001`**
- **`read_only: true`** root filesystem with `tmpfs: /tmp:rw,noexec,nosuid,size=64m`
- **`cap_drop: [ALL]`** and **`security_opt: [no-new-privileges:true]`**
- Host port bound strictly to loopback: **`127.0.0.1:8000:8000`** (`CYBERGUARD_HOST=0.0.0.0` only inside the isolated container namespace)
- Persistent `./data:/app/data` volume for SQLite memory, audit log, rules, lessons, and regression cases
- Built-in Python healthcheck polling `http://127.0.0.1:8000/api/health`
- No intentionally vulnerable target services included

```bash
mkdir -p data
sudo chown 10001:10001 data   # Linux: ensure non-root container user can write to ./data
docker compose up --build -d
docker compose ps
```

Open **`http://127.0.0.1:8000`**. To stop:

```bash
docker compose down
```

---

## Environment Variables Reference

All variables are optional; defaults work out of the box in `TIER_0_OFFLINE` mode.

| Variable | Default | Description |
|---|---|---|
| `CYBERGUARD_HOST` | `127.0.0.1` | Bind address for Uvicorn (`0.0.0.0` is used only inside Docker; keep loopback on host). |
| `CYBERGUARD_PORT` | `8000` | HTTP port for the Web UI and REST/SSE API. |
| `CYBERGUARD_DATA_DIR` | `./data` | Directory for `memory.db`, `audit_log.jsonl`, `mistakes.jsonl`, `learned_rules.json`, `learned_lessons.json`, `scope.json`, `egress_allowlist.json`, `rule_history/`, and `regression_cases/`. |
| `CYBERGUARD_PROMPTS_DIR` | `./prompts` | Directory containing versioned role prompts and `manifest.json`. |
| `CYBERGUARD_MAX_STEPS` | `12` | Default orchestrator step budget before halting with `HALTED_BUDGET`. |
| `CYBERGUARD_TIMEOUT_SEC` | `120` | Wall-clock timeout in seconds per scan run. |
| `CYBERGUARD_LLM_PROVIDER` | `offline` | Active reasoning provider: `offline`, `ollama`, or `openai_compat`. |
| `OLLAMA_HOST` | `127.0.0.1:11434` | Local Ollama host:port (loopback recommended). |
| `CYBERGUARD_OLLAMA_MODEL` | `qwen3:8b` | Default Ollama model tag when `ollama` provider is active. |
| `CYBERGUARD_LLM_TIMEOUT_SEC` | `90` | Request timeout in seconds for local LLM calls. |
| `CYBERGUARD_OPENAI_BASE_URL` | `""` | Base URL for optional OpenAI-compatible server. |
| `CYBERGUARD_OPENAI_MODEL` | `""` | Model name for optional OpenAI-compatible server. |
| `OPENAI_COMPAT_API_KEY` | `""` | Optional API key for OpenAI-compatible server (never auto-switches away from `offline`). |

---

## REST & SSE API Reference

All endpoints are prefixed with `/api`. Interactive OpenAPI docs are served at `http://127.0.0.1:8000/docs`.

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/health` | Health status, DB check, prompt manifest SHA-256 status, active provider, optional tool capabilities. |
| `POST` | `/api/scans` | Start a new multi-domain scan (`201 Created` → `{ run_id, status, created_at }`). |
| `GET` | `/api/scans` | List recent scan runs. |
| `GET` | `/api/scans/{run_id}` | Full scan details, summary, `agent_events[]`, `findings[]`, `remediation_plans[]`, `risk_score`. |
| `POST` | `/api/scans/{run_id}/abort` | Emergency abort kill-switch for a running scan (`ABORTED`). |
| `GET` | `/api/scans/{run_id}/stream` | `text/event-stream` SSE stream (`stage_start`, `stage_complete`, `finding`, `approval_required`, `learning_update`, `scan_complete`, `error`). |
| `GET` | `/api/scans/{run_id}/export?format=json\|markdown` | Export full scan report as JSON or Markdown. |
| `GET` | `/api/findings?scan_id=&domain=&severity=&verdict=&q=` | Query findings with domain, severity, verdict, and text filters. |
| `POST` | `/api/findings/{finding_id}/feedback` | Submit analyst verdict (`confirmed` \| `false_positive` \| `accepted_risk`), update `rule_stats`, and log `MistakeRecord`. |
| `GET` | `/api/rules` | List declarative learned rules and version. |
| `PATCH` | `/api/rules/{rule_id}` | Atomically update rule (`HIGH`/`CRITICAL` disable requires `human_approved: true`). |
| `POST` | `/api/rules/{rule_id}/rollback` | Restore previous rule version from `data/rule_history/`. |
| `GET` | `/api/learning/summary` | KPIs, average confidence, precision estimate, and 8-code mistake breakdown. |
| `GET` | `/api/learning/episodes?limit=&q=` | FTS5-searchable episodic memory. |
| `GET` | `/api/learning/mistakes?limit=` | Recent structured `MistakeRecord` entries. |
| `GET` | `/api/learning/lessons` | Active bounded, sanitized `learned_lessons.json`. |
| `GET` | `/api/learning/quarantine` | Pending anti-poisoning quarantine proposals. |
| `POST` | `/api/learning/quarantine/{item_id}/decision` | Approve or reject a quarantined proposal. |
| `POST` | `/api/learning/replay` | Replay `data/regression_cases/` against active rules. |
| `GET` | `/api/approvals/pending` | List pending HITL approval requests. |
| `POST` | `/api/approvals/{request_id}/decision` | Approve or deny a pending HITL request. |
| `POST` | `/api/tokens/revoke-all` | Immediately revoke all active HMAC `CapabilityToken`s. |
| `GET` | `/api/audit?limit=` | Inspect recent entries from `data/audit_log.jsonl`. |
| `GET` | `/api/audit/verify` | Verify SHA-256 hash-chain integrity (`valid`, `total_entries`, `broken_at_index`). |
| `GET` / `PUT` | `/api/config/scope` | Read or update `data/scope.json` (fail-closed policy). |
| `GET` / `PUT` | `/api/config/egress` | Read or update `data/egress_allowlist.json` (fail-closed allowlist). |
| `GET` | `/api/models` | Current LLM provider/model and detected local Ollama models. |
| `PUT` | `/api/models/config` | Update runtime provider configuration (`offline`, `ollama`, `openai_compat`). |

---

## Testing & Code Quality

All unit, integration, and end-to-end live smoke tests run with Python's built-in `unittest` runner (zero extra test dependencies):

```bash
# Run full test suite (security, learning, LLM provider, agents, API/SSE, E2E smoke)
python3 -m unittest discover -s tests -v

# Lint Python source and tests
ruff check app tests

# Verify frontend ES module syntax (optional, requires Node.js)
node --check app/static/js/*.js

# Validate Docker Compose configuration (optional, requires Docker)
docker compose config
```

---

## Troubleshooting

| Issue | Resolution |
|---|---|
| **Port `8000` already in use** | Run on another port: `CYBERGUARD_PORT=8080 python3 run.py` (PowerShell: `$env:CYBERGUARD_PORT="8080"; python run.py`). |
| **Ollama unreachable** | Confirm Ollama is running and listening on loopback (`127.0.0.1:11434`). Do **not** bind Ollama to `0.0.0.0` on untrusted networks. CyberGuard continues working in `offline` mode even if Ollama is stopped. |
| **Docker container cannot write `/app/data`** | Ensure the host `./data` directory exists and is writable by UID/GID `10001` (`mkdir -p data && sudo chown 10001:10001 data`). |
| **PowerShell `&&` syntax error** | Windows PowerShell 5.1 does not support `&&` / `||`. Run each command on its own line (see Windows instructions above). |
| **`pytest` not installed / isolated venv** | Tests use stdlib `unittest` — run `python3 -m unittest discover -s tests -v` directly inside your `.venv`. |
| **Audit chain verification returns `valid: false`** | Inspect `broken_at_index` returned by `GET /api/audit/verify` or `python3 -m app.cli --verify-audit`. This indicates `data/audit_log.jsonl` was edited or truncated outside the app. |
| **Cannot disable a `HIGH`/`CRITICAL` rule** | By design (monotonic safety floor), disabling high-severity rules returns HTTP `403` unless you explicitly confirm with `human_approved: true` (via the Web UI modal or API payload). |
| **No HTTP header findings in offline scan** | Expected when `headers_text` is empty: `WebAppSecAgent` skips header rules and logs a `telemetry_gap` instead of emitting false positives. Paste HTTP headers or run a loopback passive scan. |

---

## Project Structure

```text
Cyber-AI-Local-model/
├── LICENSE
├── README.md
├── PROJECT.md
├── .gitignore
├── .dockerignore
├── Dockerfile
├── docker-compose.yml
├── pyproject.toml
├── requirements.txt
├── run.py
├── prompts/
│   ├── manifest.json
│   ├── analyzer/v1.0.0.md
│   ├── critic/v1.0.0.md
│   ├── gatekeeper/v1.0.0.md
│   ├── optimizer/v1.0.0.md
│   ├── orchestrator/v1.0.0.md
│   ├── recon/v1.0.0.md
│   ├── remediation/v1.0.0.md
│   └── validator/v1.0.0.md
├── data/                        # Runtime state (auto-created, gitignored)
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
│   │   ├── deps.py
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

---

## License

This project is open source and released under the **MIT License**. See [`LICENSE`](./LICENSE) for details.
