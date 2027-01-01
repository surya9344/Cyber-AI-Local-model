"""Trainer and evaluator for CyberGuard's standalone offline AI model.

Reads ``app/data/training_corpus.json``, trains on ``split == "train"``,
computes honest held-out evaluation metrics on ``split == "eval"``, and
persists the resulting pure-JSON model to ``app/data/pretrained_model.json``.

The saved model is trained strictly on the ``train`` split so that
subsequent runs of ``eval`` against ``split == "eval"`` remain leak-free
and report honest generalization metrics.
"""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path
from typing import Any

from app.engine.standalone_model import StandaloneCyberModel, get_default_model_path


def get_default_corpus_path() -> Path:
    """Return the default path to the labeled defensive training corpus."""
    return Path(__file__).resolve().parent.parent / "data" / "training_corpus.json"


def _safe_div(numerator: float, denominator: float) -> float:
    return round(numerator / denominator, 4) if denominator > 0 else 0.0


def evaluate_model(model: StandaloneCyberModel, examples: list[dict[str, Any]]) -> dict[str, Any]:
    """Evaluate a fitted ``StandaloneCyberModel`` on a list of labeled examples."""
    if not examples:
        return {
            "eval_count": 0,
            "domain_accuracy": 0.0,
            "label_accuracy": 0.0,
            "finding_precision": 0.0,
            "finding_recall": 0.0,
            "finding_f1": 0.0,
            "severity_accuracy": 0.0,
            "per_domain_metrics": {},
        }

    domain_correct = 0
    label_correct = 0
    severity_correct = 0
    tp = fp = fn = 0

    domain_buckets: dict[str, dict[str, int]] = defaultdict(
        lambda: {
            "count": 0,
            "domain_correct": 0,
            "label_correct": 0,
            "severity_correct": 0,
            "tp": 0,
            "fp": 0,
            "fn": 0,
        }
    )

    for ex in examples:
        text = str(ex.get("text", ""))
        gold_domain = str(ex.get("domain", "")).strip().lower()
        gold_label = str(ex.get("label", "")).strip().lower()
        gold_severity = str(ex.get("severity", "")).strip().lower()

        pred = model.predict(text)
        pred_domain = str(pred.get("domain", "")).strip().lower()
        pred_label = str(pred.get("label", "")).strip().lower()
        pred_severity = str(pred.get("severity", "")).strip().lower()

        bucket = domain_buckets[gold_domain]
        bucket["count"] += 1

        if pred_domain == gold_domain:
            domain_correct += 1
            bucket["domain_correct"] += 1
        if pred_label == gold_label:
            label_correct += 1
            bucket["label_correct"] += 1
        if pred_severity == gold_severity:
            severity_correct += 1
            bucket["severity_correct"] += 1

        if pred_label == "finding" and gold_label == "finding":
            tp += 1
            bucket["tp"] += 1
        elif pred_label == "finding" and gold_label != "finding":
            fp += 1
            bucket["fp"] += 1
        elif pred_label != "finding" and gold_label == "finding":
            fn += 1
            bucket["fn"] += 1

    total = len(examples)
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _safe_div(2 * precision * recall, precision + recall)

    per_domain_metrics: dict[str, dict[str, Any]] = {}
    for dom in sorted(domain_buckets):
        b = domain_buckets[dom]
        d_prec = _safe_div(b["tp"], b["tp"] + b["fp"])
        d_rec = _safe_div(b["tp"], b["tp"] + b["fn"])
        d_f1 = _safe_div(2 * d_prec * d_rec, d_prec + d_rec)
        per_domain_metrics[dom] = {
            "count": b["count"],
            "domain_accuracy": _safe_div(b["domain_correct"], b["count"]),
            "label_accuracy": _safe_div(b["label_correct"], b["count"]),
            "finding_precision": d_prec,
            "finding_recall": d_rec,
            "finding_f1": d_f1,
            "severity_accuracy": _safe_div(b["severity_correct"], b["count"]),
        }

    return {
        "eval_count": total,
        "domain_accuracy": _safe_div(domain_correct, total),
        "label_accuracy": _safe_div(label_correct, total),
        "finding_precision": precision,
        "finding_recall": recall,
        "finding_f1": f1,
        "severity_accuracy": _safe_div(severity_correct, total),
        "per_domain_metrics": per_domain_metrics,
    }


def train_and_evaluate(
    corpus_path: Path | None = None,
    output_path: Path | None = None,
    alpha: float = 1.0,
) -> dict[str, Any]:
    """Train on ``split == "train"``, evaluate on ``split == "eval"``, and save JSON model."""
    src = Path(corpus_path) if corpus_path is not None else get_default_corpus_path()
    dst = Path(output_path) if output_path is not None else get_default_model_path()

    with src.open("r", encoding="utf-8") as fh:
        payload = json.load(fh)

    examples = payload.get("examples", [])
    if not isinstance(examples, list) or not examples:
        raise ValueError(f"Training corpus at {src} contains no examples")

    train_examples = [ex for ex in examples if str(ex.get("split", "train")).lower() == "train"]
    eval_examples = [ex for ex in examples if str(ex.get("split", "")).lower() == "eval"]

    if not train_examples:
        raise ValueError(f"Training corpus at {src} has no split=='train' examples")

    model = StandaloneCyberModel(alpha=alpha)
    model.fit(train_examples)

    eval_metrics = evaluate_model(model, eval_examples)
    metrics: dict[str, Any] = {
        "model_version": StandaloneCyberModel.VERSION,
        "corpus_version": str(payload.get("version", "unknown")),
        "corpus_path": str(src),
        "output_path": str(dst),
        "trained_on": "train_split_only",
        "alpha": float(alpha),
        "train_count": len(train_examples),
        **eval_metrics,
    }

    model.metadata = dict(metrics)
    model.save(dst)
    return metrics


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Train and evaluate CyberGuard's standalone offline AI model."
    )
    parser.add_argument(
        "--corpus",
        type=Path,
        default=None,
        help="Path to training corpus JSON (default: app/data/training_corpus.json)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Path to write pretrained model JSON (default: app/data/pretrained_model.json)",
    )
    parser.add_argument(
        "--alpha",
        type=float,
        default=1.0,
        help="Laplace/Lidstone smoothing parameter (default: 1.0)",
    )
    args = parser.parse_args(argv)
    metrics = train_and_evaluate(
        corpus_path=args.corpus,
        output_path=args.output,
        alpha=args.alpha,
    )
    print(json.dumps(metrics, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
