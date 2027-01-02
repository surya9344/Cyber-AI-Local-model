"""Pure-Python, zero-dependency, pickle-free standalone defensive AI model.

Combines:
- Unigram + bigram Laplace/Lidstone-smoothed Complement Naive Bayes heads
  (Rennie et al., 2003) for ``domain``, ``label`` (finding vs. benign), and
  label-conditioned ``severity``.
- TF-IDF cosine-similarity playbook retrieval over labeled defensive cases.
- Incremental online self-learning via ``learn_example()``.
- Atomic pure-JSON persistence (no ``pickle``, no ``eval``/``exec``).
"""

from __future__ import annotations

import json
import math
import os
import re
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_REQUIRED_KEYS = (
    "domain",
    "label",
    "severity",
)
_FINDING_SEVERITIES = ("critical", "high", "medium", "low")


def tokenize(text: str) -> list[str]:
    """Extract lowercase unigrams and bigrams from defensive security text.

    Preserves negation/polarity words (``no``, ``not``, ``yes``, ``off``, ``on``,
    ``missing``, ``disabled``, ``enabled``) because they distinguish vulnerable
    configurations from hardened baselines.
    """
    if not text:
        return []
    raw_tokens = _TOKEN_RE.findall(text.lower())
    features: list[str] = []
    expanded: list[str] = []
    for tok in raw_tokens:
        features.append(tok)
        expanded.append(tok)
        if "_" in tok:
            parts = [p for p in tok.split("_") if p]
            if len(parts) > 1:
                features.extend(parts)
    for i in range(len(expanded) - 1):
        features.append(f"{expanded[i]}__{expanded[i + 1]}")
    return features


def _softmax(log_scores: dict[str, float]) -> dict[str, float]:
    """Numerically stable softmax over class log-scores."""
    if not log_scores:
        return {}
    max_score = max(log_scores.values())
    exps = {k: math.exp(v - max_score) for k, v in log_scores.items()}
    total = sum(exps.values())
    if total <= 0.0:
        uniform = 1.0 / len(log_scores)
        return {k: uniform for k in log_scores}
    return {k: v / total for k, v in exps.items()}


class _NBHead:
    """Incremental smoothed Complement Naive Bayes head."""

    def __init__(self, alpha: float = 1.0) -> None:
        self.alpha = float(alpha)
        self.class_doc_counts: dict[str, int] = defaultdict(int)
        self.class_token_counts: dict[str, Counter[str]] = defaultdict(Counter)
        self.class_total_tokens: dict[str, int] = defaultdict(int)
        self.all_token_counts: Counter[str] = Counter()
        self.all_total_tokens: int = 0
        self.vocab: set[str] = set()
        self.total_docs: int = 0

    def add(self, label: str, token_counts: Counter[str]) -> None:
        """Incrementally update counts with one labeled document."""
        if not label:
            return
        self.class_doc_counts[label] += 1
        self.total_docs += 1
        if token_counts:
            self.class_token_counts[label].update(token_counts)
            doc_total = sum(token_counts.values())
            self.class_total_tokens[label] += doc_total
            self.all_token_counts.update(token_counts)
            self.all_total_tokens += doc_total
            self.vocab.update(token_counts.keys())

    def predict(self, token_counts: Counter[str]) -> tuple[str, float]:
        """Return ``(best_class, confidence)`` using Complement Naive Bayes."""
        if self.total_docs == 0 or not self.class_doc_counts:
            return "unknown", 0.0
        if len(self.class_doc_counts) == 1:
            only_cls = next(iter(self.class_doc_counts))
            return only_cls, 1.0
        vocab_size = max(len(self.vocab), 1)
        alpha = self.alpha
        scores: dict[str, float] = {}
        for cls in self.class_doc_counts:
            comp_total = self.all_total_tokens - self.class_total_tokens[cls]
            denom = comp_total + alpha * vocab_size
            cls_tokens = self.class_token_counts[cls]
            score = 0.0
            for token, count in token_counts.items():
                if token not in self.vocab:
                    continue
                comp_count = self.all_token_counts[token] - cls_tokens.get(token, 0)
                score -= count * math.log((comp_count + alpha) / denom)
            scores[cls] = score
        probs = _softmax(scores)
        best_cls = max(probs, key=probs.get)  # type: ignore[arg-type]
        return best_cls, round(float(probs[best_cls]), 4)

    def to_dict(self) -> dict[str, Any]:
        return {
            "alpha": self.alpha,
            "total_docs": self.total_docs,
            "class_doc_counts": dict(self.class_doc_counts),
            "class_total_tokens": dict(self.class_total_tokens),
            "class_token_counts": {k: dict(v) for k, v in self.class_token_counts.items()},
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> _NBHead:
        head = cls(alpha=float(data.get("alpha", 1.0)))
        head.total_docs = int(data.get("total_docs", 0))
        head.class_doc_counts = defaultdict(int, {k: int(v) for k, v in data.get("class_doc_counts", {}).items()})
        head.class_total_tokens = defaultdict(int, {k: int(v) for k, v in data.get("class_total_tokens", {}).items()})
        head.class_token_counts = defaultdict(Counter)
        head.all_token_counts = Counter()
        head.all_total_tokens = 0
        for label, counts in data.get("class_token_counts", {}).items():
            c = Counter({tok: int(cnt) for tok, cnt in counts.items()})
            head.class_token_counts[label] = c
            head.all_token_counts.update(c)
            head.all_total_tokens += head.class_total_tokens.get(label, sum(c.values()))
            head.vocab.update(c.keys())
        return head


class StandaloneCyberModel:
    """Offline defensive cybersecurity classifier and playbook retriever."""

    VERSION = "3.0.0"

    def __init__(self, alpha: float = 1.0) -> None:
        if alpha <= 0:
            raise ValueError("alpha must be positive")
        self.alpha = float(alpha)
        self._heads: dict[str, _NBHead] = {key: _NBHead(alpha=self.alpha) for key in _REQUIRED_KEYS}
        self._finding_severity_head: _NBHead = _NBHead(alpha=self.alpha)
        self._doc_freq: dict[str, int] = defaultdict(int)
        self._cases: list[dict[str, Any]] = []
        self._case_tfs: list[Counter[str]] = []
        self._case_tfidf: list[dict[str, float]] = []
        self._case_norms: list[float] = []
        self._index_dirty: bool = True
        self._learned_count: int = 0
        self.metadata: dict[str, Any] = {}

    def _add_example(self, example: dict[str, Any], is_learned: bool = False) -> None:
        text = str(example.get("text", "")).strip()
        if not text:
            return
        domain = str(example.get("domain", "unknown")).strip().lower() or "unknown"
        label = str(example.get("label", "benign")).strip().lower() or "benign"
        severity = str(example.get("severity", "info")).strip().lower() or "info"
        category = str(example.get("category", "general")).strip() or "general"
        remediation = str(example.get("remediation", "")).strip()
        case_id = str(example.get("id", f"case_{len(self._cases) + 1:04d}"))

        tokens = tokenize(text)
        tf = Counter(tokens)

        self._heads["domain"].add(domain, tf)
        self._heads["label"].add(label, tf)
        self._heads["severity"].add(severity, tf)
        if label == "finding" and severity in _FINDING_SEVERITIES:
            self._finding_severity_head.add(severity, tf)

        for tok in tf:
            self._doc_freq[tok] += 1

        self._cases.append(
            {
                "id": case_id,
                "domain": domain,
                "label": label,
                "severity": severity,
                "category": category,
                "text": text,
                "remediation": remediation,
            }
        )
        self._case_tfs.append(tf)
        self._index_dirty = True
        if is_learned:
            self._learned_count += 1

    def _idf(self, token: str) -> float:
        n_docs = len(self._cases)
        df = self._doc_freq.get(token, 0)
        return math.log((n_docs + 1.0) / (df + 1.0)) + 1.0

    def _rebuild_tfidf_index(self) -> None:
        self._case_tfidf = []
        self._case_norms = []
        for tf in self._case_tfs:
            vec: dict[str, float] = {}
            sq_sum = 0.0
            for tok, count in tf.items():
                weight = (1.0 + math.log(count)) * self._idf(tok)
                vec[tok] = weight
                sq_sum += weight * weight
            self._case_tfidf.append(vec)
            self._case_norms.append(math.sqrt(sq_sum))
        self._index_dirty = False

    def fit(self, examples: list[dict[str, Any]]) -> dict[str, Any]:
        """Train the model from scratch on a list of labeled example dicts."""
        self._heads = {key: _NBHead(alpha=self.alpha) for key in _REQUIRED_KEYS}
        self._finding_severity_head = _NBHead(alpha=self.alpha)
        self._doc_freq = defaultdict(int)
        self._cases = []
        self._case_tfs = []
        self._case_tfidf = []
        self._case_norms = []
        self._learned_count = 0

        for example in examples:
            self._add_example(example, is_learned=False)

        self._rebuild_tfidf_index()
        return self.stats()

    def learn_example(
        self,
        text: str,
        domain: str,
        label: str,
        severity: str = "info",
        category: str = "learned",
        remediation: str = "",
    ) -> None:
        """Incrementally update the model with a single verified defensive example."""
        if not text or not text.strip():
            return
        self._add_example(
            {
                "id": f"learned_{self._learned_count + 1:04d}",
                "domain": domain,
                "label": label,
                "severity": severity,
                "category": category,
                "text": text,
                "remediation": remediation,
            },
            is_learned=True,
        )

    def _retrieve_similar(self, token_counts: Counter[str], top_k: int = 3) -> list[dict[str, Any]]:
        if not self._cases or not token_counts:
            return []
        if self._index_dirty:
            self._rebuild_tfidf_index()

        q_vec: dict[str, float] = {}
        q_sq = 0.0
        for tok, count in token_counts.items():
            if tok not in self._doc_freq:
                continue
            w = (1.0 + math.log(count)) * self._idf(tok)
            q_vec[tok] = w
            q_sq += w * w
        q_norm = math.sqrt(q_sq)
        if q_norm == 0.0:
            return []

        scored: list[tuple[float, dict[str, Any]]] = []
        for idx, c_vec in enumerate(self._case_tfidf):
            c_norm = self._case_norms[idx]
            if c_norm == 0.0:
                continue
            dot = 0.0
            for tok, qw in q_vec.items():
                cw = c_vec.get(tok)
                if cw is not None:
                    dot += qw * cw
            if dot <= 0.0:
                continue
            sim = dot / (q_norm * c_norm)
            scored.append((sim, self._cases[idx]))

        scored.sort(key=lambda item: item[0], reverse=True)
        results: list[dict[str, Any]] = []
        for score, case in scored[:top_k]:
            results.append(
                {
                    "id": case["id"],
                    "domain": case["domain"],
                    "severity": case["severity"],
                    "score": round(float(score), 4),
                    "category": case["category"],
                    "remediation": case["remediation"],
                }
            )
        return results

    def predict(self, text: str) -> dict[str, Any]:
        """Classify defensive security text and retrieve top-3 similar playbooks."""
        if not self._cases:
            return {
                "domain": "unknown",
                "domain_confidence": 0.0,
                "label": "benign",
                "label_confidence": 0.0,
                "severity": "info",
                "severity_confidence": 0.0,
                "category": "unknown",
                "remediation": "",
                "similar_cases": [],
            }

        token_counts = Counter(tokenize(text or ""))
        domain, domain_conf = self._heads["domain"].predict(token_counts)
        label, label_conf = self._heads["label"].predict(token_counts)
        if label == "benign":
            severity, severity_conf = "info", label_conf
        elif label == "finding" and self._finding_severity_head.total_docs > 0:
            severity, severity_conf = self._finding_severity_head.predict(token_counts)
        else:
            severity, severity_conf = self._heads["severity"].predict(token_counts)

        similar_cases = self._retrieve_similar(token_counts, top_k=3)
        if similar_cases:
            category = similar_cases[0]["category"]
            remediation = similar_cases[0]["remediation"]
        else:
            category = "general"
            remediation = ""

        return {
            "domain": domain,
            "domain_confidence": domain_conf,
            "label": label,
            "label_confidence": label_conf,
            "severity": severity,
            "severity_confidence": severity_conf,
            "category": category,
            "remediation": remediation,
            "similar_cases": similar_cases,
        }

    def stats(self) -> dict[str, Any]:
        """Return model metadata and class distribution summary."""
        return {
            "version": self.VERSION,
            "alpha": self.alpha,
            "total_examples": len(self._cases),
            "vocab_size": len(self._doc_freq),
            "domains": dict(self._heads["domain"].class_doc_counts),
            "labels": dict(self._heads["label"].class_doc_counts),
            "severities": dict(self._heads["severity"].class_doc_counts),
            "finding_severities": dict(self._finding_severity_head.class_doc_counts),
            "learned_count": self._learned_count,
            "metadata": dict(self.metadata),
        }

    def save(self, path: str | Path) -> None:
        """Persist the model atomically as pure JSON (no pickle)."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        heads_payload = {name: head.to_dict() for name, head in self._heads.items()}
        heads_payload["finding_severity"] = self._finding_severity_head.to_dict()
        payload = {
            "version": self.VERSION,
            "alpha": self.alpha,
            "learned_count": self._learned_count,
            "metadata": self.metadata,
            "heads": heads_payload,
            "doc_freq": dict(self._doc_freq),
            "cases": self._cases,
        }
        tmp_path: str | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=target.parent,
                prefix=f".{target.name}.",
                suffix=".tmp",
                delete=False,
            ) as tmp:
                tmp_path = tmp.name
                json.dump(payload, tmp, indent=2, ensure_ascii=False)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp_path, target)
            tmp_path = None
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    @classmethod
    def load(cls, path: str | Path) -> StandaloneCyberModel:
        """Load a model saved with ``save()`` from pure JSON (v1.0.0, v2.0.0, and v3.0.0)."""
        source = Path(path)
        with source.open("r", encoding="utf-8") as fh:
            payload = json.load(fh)
        model = cls(alpha=float(payload.get("alpha", 1.0)))
        model._learned_count = int(payload.get("learned_count", 0))
        model.metadata = dict(payload.get("metadata", {}))
        heads_data = payload.get("heads", {})
        for name in _REQUIRED_KEYS:
            if name in heads_data:
                model._heads[name] = _NBHead.from_dict(heads_data[name])
        if "finding_severity" in heads_data:
            model._finding_severity_head = _NBHead.from_dict(heads_data["finding_severity"])
        else:
            model._finding_severity_head = _NBHead(alpha=model.alpha)
        model._doc_freq = defaultdict(int, {k: int(v) for k, v in payload.get("doc_freq", {}).items()})
        model._cases = list(payload.get("cases", []))
        model._case_tfs = [Counter(tokenize(str(case.get("text", "")))) for case in model._cases]
        model._index_dirty = True
        model._rebuild_tfidf_index()
        return model


def get_default_model_path() -> Path:
    """Return the default path for the pretrained standalone model JSON."""
    return Path(__file__).resolve().parent.parent / "data" / "pretrained_model.json"


def load_default_model() -> StandaloneCyberModel | None:
    """Load the default pretrained model if present and valid, else return None."""
    path = get_default_model_path()
    if not path.is_file():
        return None
    try:
        return StandaloneCyberModel.load(path)
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
        return None
