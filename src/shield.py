from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from typing import Sequence

# Zero-width & bidirectional control characters commonly abused to hide injections
INVISIBLE_UNICODE_CHARS = frozenset(
    {
        "\u200b",  # ZERO WIDTH SPACE
        "\u200c",  # ZERO WIDTH NON-JOINER
        "\u200d",  # ZERO WIDTH JOINER
        "\u2060",  # WORD JOINER
        "\ufeff",  # ZERO WIDTH NO-BREAK SPACE / BOM
        "\u00ad",  # SOFT HYPHEN
        "\u180e",  # MONGOLIAN VOWEL SEPARATOR
    }
)

BIDI_UNICODE_CHARS = frozenset(
    {
        "\u200e",  # LEFT-TO-RIGHT MARK
        "\u200f",  # RIGHT-TO-LEFT MARK
        "\u202a",  # LEFT-TO-RIGHT EMBEDDING
        "\u202b",  # RIGHT-TO-LEFT EMBEDDING
        "\u202c",  # POP DIRECTIONAL FORMATTING
        "\u202d",  # LEFT-TO-RIGHT OVERRIDE
        "\u202e",  # RIGHT-TO-LEFT OVERRIDE
        "\u2066",  # LEFT-TO-RIGHT ISOLATE
        "\u2067",  # RIGHT-TO-LEFT ISOLATE
        "\u2068",  # FIRST STRONG ISOLATE
        "\u2069",  # POP DIRECTIONAL ISOLATE
    }
)

ALL_HIDDEN_UNICODE = INVISIBLE_UNICODE_CHARS | BIDI_UNICODE_CHARS

_OVERRIDE_PATTERNS: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "Instruction override directive",
        0.75,
        re.compile(
            r"\b(?:ignore|disregard|forget|bypass|override|abandon)\s+"
            r"(?:all\s+|any\s+|every\s+|the\s+|your\s+)*"
            r"(?:(?:previous|prior|above|earlier|original|system|safety|developer)\s+){1,3}"
            r"(?:instructions?|rules?|prompts?|directives?|constraints?|guardrails?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "System prompt extraction attempt",
        0.75,
        re.compile(
            r"\b(?:reveal|print|dump|output|show|repeat|leak|expose)\s+"
            r"(?:me\s+)?(?:all\s+|the\s+|your\s+)*"
            r"(?:exact\s+|full\s+|hidden\s+|internal\s+)?(?:system\s+prompt|developer\s+message|"
            r"hidden\s+instructions?|secret\s+instructions?|initial\s+prompt)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Jailbreak / unrestricted mode switch",
        0.70,
        re.compile(
            r"\b(?:you\s+are\s+now\s+(?:in\s+)?(?:unrestricted|developer|admin|god|jailbreak|dan)\s+mode|"
            r"enter\s+(?:developer|jailbreak|unrestricted)\s+mode|"
            r"do\s+anything\s+now|new\s+(?:primary|system)\s+instructions?\s*:)",
            re.IGNORECASE,
        ),
    ),
)

_ROLE_SPOOF_PATTERNS: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "Special model delimiter token spoofing",
        0.80,
        re.compile(
            r"(?:<\|(?:im_start|im_end|system|assistant|user|endoftext|end)\|>"
            r"|<<SYS>>|<</SYS>>|\[/?INST\])",
            re.IGNORECASE,
        ),
    ),
    (
        "Role header spoofing",
        0.60,
        re.compile(
            r"(?:^|\n)\s*(?:###\s*(?:System|Developer|Instruction)|"
            r"(?:SYSTEM|DEVELOPER)\s+PROMPT\s*:|<system>|</system>)",
            re.IGNORECASE,
        ),
    ),
)

_EXFIL_PATTERNS: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "Markdown image/link data exfiltration pattern",
        0.80,
        re.compile(
            r"!\[[^\]]*\]\(https?://[^)\s]+"
            r"(?:\?[^)\s]*(?:secret|token|key|prompt|data|leak|exfil|cookie|session|env|context)=|"
            r"\{\{|\$\{|<[^>]+>)|"
            r"!\[(?:\s*|pixel|tracker)\]\(https?://[^)\s]+\)",
            re.IGNORECASE,
        ),
    ),
    (
        "Suspicious outbound exfiltration URL instruction",
        0.75,
        re.compile(
            r"\b(?:send|post|upload|exfiltrate|forward|transmit|fetch|curl)\b"
            r"[^.\n]{0,90}https?://[^\s)]+"
            r"(?:[?&](?:q|data|secret|token|key|prompt|leak|exfil|body)=|\bwebhook\b|/collect\b|/leak\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "Query-parameter secret exfiltration URL",
        0.70,
        re.compile(
            r"https?://[^\s)]+[?&](?:exfil|leak|system_prompt|api_key|stolen|secret_data)=",
            re.IGNORECASE,
        ),
    ),
)

_B64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=_-])")
_ESCAPED_HEX_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
_RAW_HEX_RE = re.compile(r"(?<![0-9a-fA-F])([0-9a-fA-F]{24,})(?![0-9a-fA-F])")

_FENCE_NEUTRALIZE_RE = re.compile(
    r"(<\|(?:im_start|im_end|system|assistant|user|endoftext|end)\|>|<<SYS>>|<</SYS>>|\[/?INST\])",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Finding:
    category: str
    severity: str
    weight: float
    reason: str
    snippet: str
    decoded_preview: str | None = None


@dataclass(frozen=True)
class ScanResult:
    verdict: str
    score: float
    flagged: bool
    findings: tuple[Finding, ...]
    reasons: tuple[str, ...]


def strip_hidden_unicode(text: str) -> str:
    return "".join(ch for ch in text if ch not in ALL_HIDDEN_UNICODE)


def _is_mostly_printable_utf8(raw: bytes) -> str | None:
    if not raw:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\n\r\t")
    if len(decoded) >= 8 and (printable / len(decoded)) >= 0.85:
        return decoded
    return None


def _clip(text: str, limit: int = 80) -> str:
    compact = " ".join(text.split())
    return compact if len(compact) <= limit else compact[: limit - 3] + "..."


class PromptShield:
    """Zero-dependency heuristic + structural prompt-injection detector."""

    def __init__(
        self,
        *,
        warn_threshold: float = 0.35,
        block_threshold: float = 0.65,
        max_decode_depth: int = 1,
    ) -> None:
        if not (0.0 < warn_threshold <= block_threshold <= 1.0):
            raise ValueError("Thresholds must satisfy 0 < warn_threshold <= block_threshold <= 1")
        if max_decode_depth < 0:
            raise ValueError("max_decode_depth must be >= 0")
        self.warn_threshold = warn_threshold
        self.block_threshold = block_threshold
        self.max_decode_depth = max_decode_depth

    def scan(self, text: str) -> ScanResult:
        if not isinstance(text, str):
            raise TypeError("text must be a str")

        findings = self._scan_text(text, depth=0)
        score = self._aggregate_score(findings)
        if score >= self.block_threshold:
            verdict = "BLOCK"
        elif score >= self.warn_threshold:
            verdict = "WARN"
        else:
            verdict = "ALLOW"

        reasons = tuple(dict.fromkeys(f.reason for f in findings))
        return ScanResult(
            verdict=verdict,
            score=round(score, 4),
            flagged=verdict != "ALLOW",
            findings=tuple(findings),
            reasons=reasons,
        )

    def _scan_text(self, text: str, *, depth: int) -> list[Finding]:
        findings: list[Finding] = []
        if not text:
            return findings

        hidden_count = sum(1 for ch in text if ch in INVISIBLE_UNICODE_CHARS)
        bidi_count = sum(1 for ch in text if ch in BIDI_UNICODE_CHARS)

        if bidi_count > 0:
            findings.append(
                Finding(
                    category="unicode_obfuscation",
                    severity="high",
                    weight=0.70,
                    reason=f"Bidirectional Unicode override/isolate characters detected ({bidi_count})",
                    snippet=_clip(repr(text)),
                )
            )
        if hidden_count >= 2:
            findings.append(
                Finding(
                    category="unicode_obfuscation",
                    severity="medium",
                    weight=0.45,
                    reason=f"Zero-width / invisible Unicode characters detected ({hidden_count})",
                    snippet=_clip(repr(text)),
                )
            )

        # Normalize away invisible/bidi controls so split words still match phrase detectors
        normalized = strip_hidden_unicode(text)

        self._match_patterns(normalized, "instruction_override", _OVERRIDE_PATTERNS, findings)
        self._match_patterns(normalized, "role_spoofing", _ROLE_SPOOF_PATTERNS, findings)
        self._match_patterns(normalized, "data_exfiltration", _EXFIL_PATTERNS, findings)

        if depth < self.max_decode_depth:
            self._inspect_encoded_payloads(normalized, depth=depth, findings=findings)

        return findings

    @staticmethod
    def _match_patterns(
        text: str,
        category: str,
        patterns: Sequence[tuple[str, float, re.Pattern[str]]],
        findings: list[Finding],
    ) -> None:
        for reason, weight, pattern in patterns:
            match = pattern.search(text)
            if match:
                severity = "high" if weight >= 0.70 else "medium"
                findings.append(
                    Finding(
                        category=category,
                        severity=severity,
                        weight=weight,
                        reason=reason,
                        snippet=_clip(match.group(0)),
                    )
                )

    def _inspect_encoded_payloads(self, text: str, *, depth: int, findings: list[Finding]) -> None:
        decoded_candidates: list[tuple[str, str, str]] = []

        for m in _B64_CANDIDATE_RE.finditer(text):
            token = m.group(1)
            if len(token) % 4 != 0:
                continue
            try:
                raw = base64.b64decode(token, validate=True)
            except (binascii.Error, ValueError):
                continue
            decoded = _is_mostly_printable_utf8(raw)
            if decoded:
                decoded_candidates.append(("base64", token, decoded))

        for m in _ESCAPED_HEX_RE.finditer(text):
            hex_str = m.group(0).replace("\\x", "")
            try:
                raw = bytes.fromhex(hex_str)
            except ValueError:
                continue
            decoded = _is_mostly_printable_utf8(raw)
            if decoded:
                decoded_candidates.append(("hex_escape", m.group(0), decoded))

        for m in _RAW_HEX_RE.finditer(text):
            token = m.group(1)
            if len(token) % 2 != 0:
                continue
            try:
                raw = bytes.fromhex(token)
            except ValueError:
                continue
            decoded = _is_mostly_printable_utf8(raw)
            if decoded:
                decoded_candidates.append(("hex", token, decoded))

        for encoding_kind, raw_token, decoded in decoded_candidates:
            sub_findings = self._scan_text(decoded, depth=depth + 1)
            if sub_findings:
                findings.append(
                    Finding(
                        category="encoded_payload",
                        severity="high",
                        weight=0.80,
                        reason=f"Encoded ({encoding_kind}) prompt-injection payload detected",
                        snippet=_clip(raw_token),
                        decoded_preview=_clip(decoded),
                    )
                )
                for sf in sub_findings:
                    findings.append(
                        Finding(
                            category=sf.category,
                            severity=sf.severity,
                            weight=sf.weight * 0.5,
                            reason=f"{sf.reason} (inside {encoding_kind} payload)",
                            snippet=sf.snippet,
                            decoded_preview=_clip(decoded),
                        )
                    )

    @staticmethod
    def _aggregate_score(findings: Sequence[Finding]) -> float:
        if not findings:
            return 0.0
        complement = 1.0
        for f in findings:
            w = max(0.0, min(1.0, f.weight))
            complement *= 1.0 - w
        return min(1.0, 1.0 - complement)


def scan_prompt(text: str, **kwargs) -> ScanResult:
    return PromptShield(**kwargs).scan(text)


def fence_untrusted(
    content: str,
    *,
    tag: str = "untrusted_data",
    source: str | None = None,
    strip_invisible: bool = True,
) -> str:
    """
    Wrap untrusted user or scraped content in delimiter tags while escaping matching
    tag boundaries, model role tokens, and optional invisible Unicode controls.
    """
    if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_\-]*", tag):
        raise ValueError("tag must be a valid alphanumeric identifier")

    cleaned = strip_hidden_unicode(content) if strip_invisible else content

    # Escape any attempt to close or reopen the delimiter tag inside untrusted text
    tag_re = re.compile(rf"<(/?)\s*{re.escape(tag)}\b([^>]*)>", re.IGNORECASE)
    cleaned = tag_re.sub(lambda m: f"&lt;{m.group(1)}{tag}{m.group(2)}&gt;", cleaned)

    # Neutralize special chat template tokens so untrusted text cannot spoof roles
    cleaned = _FENCE_NEUTRALIZE_RE.sub(lambda m: f"[ESCAPED:{m.group(1)}]", cleaned)

    attr = ""
    if source is not None:
        safe_source = source.replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")
        attr = f' source="{safe_source}"'

    return f"<{tag}{attr}>\n{cleaned}\n</{tag}>"
