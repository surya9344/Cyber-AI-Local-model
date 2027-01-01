"""Headless CLI for CyberGuard Multi-Agent AI."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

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


def _format_metrics(title: str, metrics: dict[str, Any]) -> str:
    lines = [
        title,
        f"  Eval Samples:      {metrics.get('eval_count', 0)}",
    ]
    if "train_count" in metrics:
        lines.insert(1, f"  Train Samples:     {metrics.get('train_count', 0)}")
    lines.extend(
        [
            f"  Domain Accuracy:   {metrics.get('domain_accuracy', 0.0):.4f}",
            f"  Label Accuracy:    {metrics.get('label_accuracy', 0.0):.4f}",
            f"  Finding Precision: {metrics.get('finding_precision', 0.0):.4f}",
            f"  Finding Recall:    {metrics.get('finding_recall', 0.0):.4f}",
            f"  Finding F1:        {metrics.get('finding_f1', 0.0):.4f}",
            f"  Severity Accuracy: {metrics.get('severity_accuracy', 0.0):.4f}",
        ]
    )
    if metrics.get("model_path"):
        lines.append(f"  Model Path:        {metrics['model_path']}")
    per_domain = metrics.get("per_domain_metrics") or {}
    if per_domain:
        lines.append("  Per-Domain Metrics:")
        for domain, dm in sorted(per_domain.items()):
            lines.append(
                f"    - {domain}: n={dm.get('count', 0)}, "
                f"label_acc={dm.get('label_accuracy', 0.0):.4f}, "
                f"severity_acc={dm.get('severity_accuracy', 0.0):.4f}"
            )
    return "\n".join(lines)


def _compute_eval_metrics(model: Any, examples: list[dict[str, Any]]) -> dict[str, Any]:
    eval_count = len(examples)
    domain_correct = 0
    label_correct = 0
    severity_correct = 0
    tp = fp = fn = 0
    per_domain: dict[str, dict[str, int]] = {}

    for ex in examples:
        pred = model.predict(str(ex.get("text", "")))
        exp_domain = str(ex.get("domain", ""))
        exp_label = str(ex.get("label", ""))
        exp_sev = str(ex.get("severity", ""))
        pred_domain = str(pred.get("domain", ""))
        pred_label = str(pred.get("label", ""))
        pred_sev = str(pred.get("severity", ""))

        bucket = per_domain.setdefault(
            exp_domain, {"count": 0, "domain_correct": 0, "label_correct": 0, "severity_correct": 0}
        )
        bucket["count"] += 1

        if pred_domain == exp_domain:
            domain_correct += 1
            bucket["domain_correct"] += 1
        if pred_label == exp_label:
            label_correct += 1
            bucket["label_correct"] += 1
        if pred_sev == exp_sev:
            severity_correct += 1
            bucket["severity_correct"] += 1

        if pred_label == "finding" and exp_label == "finding":
            tp += 1
        elif pred_label == "finding" and exp_label != "finding":
            fp += 1
        elif pred_label != "finding" and exp_label == "finding":
            fn += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    per_domain_metrics: dict[str, dict[str, Any]] = {}
    for domain, b in sorted(per_domain.items()):
        n = b["count"]
        per_domain_metrics[domain] = {
            "count": n,
            "domain_accuracy": round(b["domain_correct"] / n, 4) if n else 0.0,
            "label_accuracy": round(b["label_correct"] / n, 4) if n else 0.0,
            "severity_accuracy": round(b["severity_correct"] / n, 4) if n else 0.0,
        }

    return {
        "eval_count": eval_count,
        "domain_accuracy": round(domain_correct / eval_count, 4) if eval_count else 0.0,
        "label_accuracy": round(label_correct / eval_count, 4) if eval_count else 0.0,
        "finding_precision": round(precision, 4),
        "finding_recall": round(recall, 4),
        "finding_f1": round(f1, 4),
        "severity_accuracy": round(severity_correct / eval_count, 4) if eval_count else 0.0,
        "per_domain_metrics": per_domain_metrics,
    }


def _cmd_train(argv: list[str]) -> int:
    from app.engine.trainer import train_and_evaluate

    parser = argparse.ArgumentParser(
        prog="cyberguard-cli train",
        description="Train and evaluate the standalone offline defensive model.",
    )
    parser.add_argument("--corpus", default=None, help="Path to training_corpus.json")
    parser.add_argument("--output", default=None, help="Output path for pretrained_model.json")
    parser.add_argument("--json", action="store_true", help="Print metrics as JSON")
    args = parser.parse_args(argv)

    corpus_path = Path(args.corpus) if args.corpus else None
    output_path = Path(args.output) if args.output else None
    metrics = train_and_evaluate(corpus_path=corpus_path, output_path=output_path)

    if args.json:
        print(json.dumps(metrics, indent=2))
    else:
        print(_format_metrics("CyberGuard Standalone Model Training Complete", metrics))
    return 0


def _cmd_eval(argv: list[str]) -> int:
    from app.engine.standalone_model import StandaloneCyberModel, get_default_model_path

    default_corpus = Path(__file__).resolve().parent / "data" / "training_corpus.json"
    parser = argparse.ArgumentParser(
        prog="cyberguard-cli eval",
        description="Evaluate pretrained_model.json against the held-out eval split.",
    )
    parser.add_argument("--model", default=None, help="Path to pretrained_model.json")
    parser.add_argument("--corpus", default=None, help="Path to training_corpus.json")
    parser.add_argument("--json", action="store_true", help="Print metrics as JSON")
    args = parser.parse_args(argv)

    model_path = Path(args.model) if args.model else get_default_model_path()
    corpus_path = Path(args.corpus) if args.corpus else default_corpus

    if not model_path.exists():
        print(f"Error: model file not found at {model_path}", file=sys.stderr)
        return 1
    if not corpus_path.exists():
        print(f"Error: corpus file not found at {corpus_path}", file=sys.stderr)
        return 1

    model = StandaloneCyberModel.load(model_path)
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    eval_examples = [
        ex for ex in corpus.get("examples", []) if isinstance(ex, dict) and ex.get("split") == "eval"
    ]
    metrics = _compute_eval_metrics(model, eval_examples)
    metrics["model_path"] = str(model_path)
    metrics["corpus_path"] = str(corpus_path)

    if args.json:
        print(json.dumps(metrics, indent=2))
    else:
        print(_format_metrics("CyberGuard Standalone Model Evaluation", metrics))
    return 0


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "train":
        return _cmd_train(raw_argv[1:])
    if raw_argv and raw_argv[0] == "eval":
        return _cmd_eval(raw_argv[1:])

    parser = argparse.ArgumentParser(
        prog="cyberguard-cli",
        description="Strictly defensive, local-first multi-agent cybersecurity scanner & self-learning console.",
        epilog="Subcommands: train [--json], eval [--json]",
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
    args = parser.parse_args(raw_argv)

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
