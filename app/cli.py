"""Headless CLI for CyberGuard Multi-Agent AI."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from app.config import get_settings
from app.engine.agents.reporter_agent import render_markdown_report
from app.main import build_container
from app.schemas import Domain, ScanRequest


def _parse_domains(raw: str) -> list[Domain]:
    mapping = {d.value: d for d in Domain}
    out: list[Domain] = []
    for item in raw.split(","):
        key = item.strip().lower()
        if not key:
            continue
        if key not in mapping:
            raise ValueError(f"Unknown domain {key!r}. Valid options: {', '.join(mapping)}")
        if mapping[key] not in out:
            out.append(mapping[key])
    return out or list(Domain)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cyberguard-cli",
        description="Strictly defensive, local-first multi-agent cybersecurity scanner & self-learning console.",
    )
    parser.add_argument("--target", default="127.0.0.1", help="Target host/label (default: 127.0.0.1)")
    parser.add_argument(
        "--mode",
        choices=["local", "offline", "passive", "full"],
        default="local",
        help="Execution mode (default: local / TIER_0_OFFLINE)",
    )
    parser.add_argument(
        "--domains",
        default="os,network,app,webapp",
        help="Comma-separated domains: os,network,app,webapp",
    )
    parser.add_argument("--target-path", default=None, help="Optional local path for read-only AppSec static scan")
    parser.add_argument("--headers-file", default=None, help="Optional file containing raw HTTP response headers")
    parser.add_argument("--config-file", default=None, help="Optional firewall/app config file to analyze")
    parser.add_argument("--log-file", default=None, help="Optional log file for defensive anomaly analysis")
    parser.add_argument("--max-steps", type=int, default=None, help="Override orchestrator max_steps budget")
    parser.add_argument("--json", action="store_true", help="Print full scan report as JSON")
    parser.add_argument("--export-md", default=None, help="Write Markdown report to this path")
    parser.add_argument("--replay-tests", action="store_true", help="Run self-learning regression replay suite and exit")
    parser.add_argument("--verify-audit", action="store_true", help="Verify SHA-256 audit log chain and exit")
    args = parser.parse_args(argv)

    settings = get_settings()
    container = build_container(settings)
    try:
        if args.verify_audit:
            result = container.audit_log.verify_chain()
            print(json.dumps(result, indent=2))
            return 0 if result.get("valid") else 1

        if args.replay_tests:
            result = container.learning.run_regression_replay()
            print(json.dumps(result, indent=2))
            return 0 if not result.get("failures") else 1

        domains = _parse_domains(args.domains)
        headers_text = Path(args.headers_file).read_text(encoding="utf-8", errors="replace") if args.headers_file else None
        config_text = Path(args.config_file).read_text(encoding="utf-8", errors="replace") if args.config_file else None
        log_text = Path(args.log_file).read_text(encoding="utf-8", errors="replace") if args.log_file else None

        req = ScanRequest(
            target=args.target,
            mode=args.mode,
            domains=domains,
            target_path=args.target_path,
            headers_text=headers_text,
            config_text=config_text,
            log_text=log_text,
            max_steps=args.max_steps,
        )
        scan = container.orchestrator.run_scan_sync(req)

        if args.export_md:
            md_path = Path(args.export_md)
            md_path.parent.mkdir(parents=True, exist_ok=True)
            md_path.write_text(render_markdown_report(scan), encoding="utf-8")

        if args.json:
            print(json.dumps(scan, indent=2))
        else:
            summary = scan.get("summary") or {}
            print(f"CyberGuard Scan Complete: {scan['run_id']}")
            print(f"  Status:     {scan['status']}")
            print(f"  Target:     {scan['target']} ({scan['mode']})")
            print(f"  Risk Score: {scan['risk_score']}/100 (Grade {summary.get('grade', 'A')})")
            print(f"  Findings:   {scan['findings_count']} (confirmed={scan['confirmed_count']}, fp={scan['false_positive_count']})")
            print(f"  Provider:   {scan['provider']}")
            if args.export_md:
                print(f"  Markdown:   {args.export_md}")
        return 0
    finally:
        container.db.close()


if __name__ == "__main__":
    sys.exit(main())
