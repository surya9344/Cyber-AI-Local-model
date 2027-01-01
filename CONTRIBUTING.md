# Contributing to CyberGuard Multi-Agent AI

Thank you for your interest in contributing to **CyberGuard Multi-Agent AI**! This project is open source under the [MIT License](LICENSE) and welcomes defensive security checks, UI improvements, documentation, and bug fixes.

## Core Principles

1. **Strictly Defensive Only** — Contributions must focus on defensive auditing, posture hardening, validation, remediation guidance, and education. Offensive exploits, weaponized payloads, brute-force modules, credential harvesting, or unauthorized scanning tools will **not** be accepted.
2. **Offline-First & Local-First** — Features must continue to work in `TIER_0_OFFLINE` mode with zero mandatory external API keys or GPU requirements.
3. **Human-in-the-Loop Safety** — Remediation suggestions must remain draft-only; never add automatic modification of production systems or unapproved external egress.
4. **Hardened by Default** — Avoid `eval`/`exec`, `shell=True`, unsafe `pickle`, unvalidated regexes (use `validate_regex_bounded`), or unescaped HTML in the Web UI.

## Local Development Setup

```bash
git clone https://github.com/surya9344/Cyber-AI-Local-model.git
cd Cyber-AI-Local-model

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install ruff
```

Run the app locally:

```bash
python3 run.py
# Open http://127.0.0.1:8000
```

## Checks to Run Before Opening a PR

Please ensure all of the following pass locally:

```bash
# Lint
ruff check app tests

# Unit & E2E smoke tests
python3 -m unittest discover -s tests -v

# CLI sanity check
python3 -m app.cli --help

# Web UI JavaScript syntax check
for f in app/static/js/*.js; do node --check "$f"; done
```

## Pull Request Guidelines

- Keep PRs focused on a single feature, fix, or documentation update.
- Add or update unit tests in `tests/` for behavioral changes.
- Do not commit runtime state files (`data/*.db`, `data/*.jsonl`, `.env`, etc.).
- Clearly describe **what** changed, **why**, and **how you verified it**.

## Good First Contribution Ideas

- Additional read-only OS / Network / AppSec / WebAppSec posture rules
- New regression replay test cases under `tests/`
- Accessibility and UX refinements in `app/static/`
- Documentation guides for additional local LLM backends (LM Studio, llama.cpp, vLLM)
