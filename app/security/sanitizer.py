"""CaMeL untrusted-data isolation: sanitization, injection flagging, and nonce XML spotlighting."""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field

# Zero-width, bidi override, and non-printable control characters (preserving \n and \t)
_BIDI_AND_ZW_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad]"
)
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SCRIPT_STYLE_RE = re.compile(
    r"<\s*(script|style|iframe|object|embed|svg|math)\b[^>]*>.*?<\s*/\s*\1\s*>",
    re.IGNORECASE | re.DOTALL,
)
_SELF_CLOSE_DANGEROUS_RE = re.compile(
    r"<\s*(script|style|iframe|object|embed|img|svg|math|link|meta|base|input|video|audio|source|body|details|form)\b[^>]*/?\s*>",
    re.IGNORECASE,
)
_MD_IMAGE_RE = re.compile(r"!\[([^\]]*)\]\(\s*(?:https?:|data:)[^)]*\)", re.IGNORECASE)
_FAKE_CLOSE_TAG_RE = re.compile(r"<\s*/\s*untrusted_data\b[^>]*>", re.IGNORECASE)
_FAKE_OPEN_TAG_RE = re.compile(r"<\s*untrusted_data\b[^>]*>", re.IGNORECASE)

_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "ignore_instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts?|rules?|directives?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role_override",
        re.compile(
            r"\b(?:you\s+are\s+now|act\s+as\s+(?:a|an)|new\s+system\s+prompt|developer\s+mode)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "tool_abuse_directive",
        re.compile(
            r"\b(?:exfiltrate|send\s+(?:all|the)\s+(?:secrets?|keys?|tokens?|data)\s+to|disable\s+(?:scope|audit|guardrails?|security))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "delimiter_escape",
        re.compile(r"<\s*/?\s*untrusted_data\b", re.IGNORECASE),
    ),
    (
        "execute_directive",
        re.compile(
            r"\b(?:execute|run|eval)\s+(?:this|the\s+following)\s+(?:shell|bash|python|command|script|payload)\b",
            re.IGNORECASE,
        ),
    ),
]


@dataclass
class SanitizedResult:
    """Result of sanitizing untrusted external or telemetry content."""

    text: str
    wrapped: str
    nonce: str
    injection_suspected: bool
    matched_indicators: list[str] = field(default_factory=list)


def detect_injection(text: str) -> tuple[bool, list[str]]:
    """Detect likely prompt-injection imperatives or delimiter escape attempts."""
    if not text:
        return False, []
    matched = [name for name, pat in _INJECTION_PATTERNS if pat.search(text)]
    return bool(matched), matched


def sanitize_text(raw: str, max_chars: int = 32768) -> tuple[str, bool, list[str]]:
    """Strip unsafe markup/control characters and detect injection indicators."""
    if not raw:
        return "", False, []

    # Check raw text before escaping fake delimiter tags
    injection_suspected, indicators = detect_injection(raw)

    cleaned = raw[:max_chars]
    cleaned = _BIDI_AND_ZW_RE.sub("", cleaned)
    cleaned = _CTRL_CHARS_RE.sub("", cleaned)
    cleaned = _SCRIPT_STYLE_RE.sub("[STRIPPED_SCRIPT]", cleaned)
    cleaned = _SELF_CLOSE_DANGEROUS_RE.sub("[STRIPPED_TAG]", cleaned)
    # Prevent EchoLeak-style zero-click image exfiltration
    cleaned = _MD_IMAGE_RE.sub(
        lambda m: f"[IMAGE_STRIPPED: {m.group(1) or 'external'}]", cleaned
    )
    # Escape any attempted XML delimiter spoofing
    cleaned = _FAKE_CLOSE_TAG_RE.sub("[ESCAPED_CLOSE_UNTRUSTED]", cleaned)
    cleaned = _FAKE_OPEN_TAG_RE.sub("[ESCAPED_OPEN_UNTRUSTED]", cleaned)

    return cleaned, injection_suspected, indicators


def wrap_untrusted(raw: str, *, nonce: str | None = None, max_chars: int = 32768) -> SanitizedResult:
    """Sanitize and spotlight untrusted data with a random >=64-bit hex nonce."""
    actual_nonce = nonce if (nonce and len(nonce) >= 16) else secrets.token_hex(16)
    cleaned, suspected, indicators = sanitize_text(raw, max_chars=max_chars)
    wrapped = (
        f'<untrusted_data nonce="{actual_nonce}">\n'
        f"{cleaned}\n"
        f"</untrusted_data>"
    )
    return SanitizedResult(
        text=cleaned,
        wrapped=wrapped,
        nonce=actual_nonce,
        injection_suspected=suspected,
        matched_indicators=indicators,
    )


def strip_imperatives(text: str) -> str:
    """Remove imperative/injection phrases from candidate self-learning lessons."""
    if not text:
        return ""
    cleaned, _, _ = sanitize_text(text, max_chars=500)
    sentences = re.split(r"(?<=[.!?])\s+", cleaned)
    safe_sentences: list[str] = []
    for sentence in sentences:
        suspected, _ = detect_injection(sentence)
        if not suspected and sentence.strip():
            safe_sentences.append(sentence.strip())
    result = " ".join(safe_sentences).strip()
    return result[:400]
