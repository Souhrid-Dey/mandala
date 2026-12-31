"""Privacy firewall: deterministic PII/secret detection, obfuscation scanning, and redaction."""

from __future__ import annotations

import base64
import math
import re
import urllib.parse
from collections import Counter
from dataclasses import dataclass

from mandala_core.contracts import SensitivityLevel

DEFAULT_ARTIFACT_SCAN_BYTES = 262_144
_ENTROPY_THRESHOLD = 4.7
_ENTROPY_MIN_LEN = 28
_BASE64_MIN_LEN = 16
_HEX_MIN_LEN = 24
_MAX_ENCODED_CANDIDATE_LEN = 65_536
_MAX_ENCODED_CANDIDATES = 1024

_PRIORITY: dict[str, int] = {
    "pem": 0,
    "api_key": 1,
    "obfuscated_secret": 2,
    "encoded_secret": 3,
    "marker": 4,
    "card": 5,
    "tax_id": 6,
    "financial": 7,
    "pii": 8,
    "entropy": 9,
}

_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
    r"(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|[\s\S]*$)"
)

_API_KEY_SPECS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("google_api_key", re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{20,}"), "AIza***"),
    ("aq_api_key", re.compile(r"(?<![A-Za-z0-9])AQ\.[0-9A-Za-z_-]{20,}"), "AQ.***"),
    ("groq_api_key", re.compile(r"(?<![A-Za-z0-9])gsk_[0-9A-Za-z]{20,}"), "gsk_***"),
    ("nvidia_api_key", re.compile(r"(?<![A-Za-z0-9])nvapi-[0-9A-Za-z_-]{20,}"), "nvapi-***"),
    ("cloudflare_api_token", re.compile(r"(?<![A-Za-z0-9])cfut_[0-9A-Za-z_-]{20,}"), "cfut_***"),
    (
        "sk_api_key",
        re.compile(r"(?<![A-Za-z0-9])sk-(?:bf-|or-|proj-|ant-)?[0-9A-Za-z_-]{16,}"),
        "sk-***",
    ),
    ("github_token", re.compile(r"(?<![A-Za-z0-9])ghp_[0-9A-Za-z]{20,}"), "ghp_***"),
    ("github_pat", re.compile(r"(?<![A-Za-z0-9])github_pat_[0-9A-Za-z_]{20,}"), "github_pat_***"),
    (
        "aws_access_key",
        re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])"),
        "AKIA***",
    ),
)

_PRIVATE_MARKER_RE = re.compile(r"(?i)\[PRIVATE\]")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
_BANK_RE = re.compile(
    r"(?i)\b(?:acct|account|iban|routing)(?:\s+(?:number|no\.?|id))?"
    r"\s*[:#=]?\s*(?=[A-Z0-9-]*\d)[A-Z0-9-]{8,}\b"
)
_CARD_RE = re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)")
_PHONE_FORMATTED_RE = re.compile(
    r"(?<![\w+-])(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{2,4}[\s.-])\d{3,4}[\s.-]\d{4}(?![\d-])"
)
_PHONE_INTL_RE = re.compile(
    r"(?<![\w+-])\+\d{1,3}(?:[\s.-]?\(?\d{2,5}\)?){2,4}(?![\d-])"
)

_BASE64_CANDIDATE_RE = re.compile(
    rf"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{{{_BASE64_MIN_LEN},}}={{0,2}}(?![A-Za-z0-9+/_-])"
)
_HEX_CANDIDATE_RE = re.compile(rf"(?<![0-9A-Fa-f])[0-9A-Fa-f]{{{_HEX_MIN_LEN},}}(?![0-9A-Fa-f])")
_URL_ENCODED_RE = re.compile(r"[^\s\"'<>]*%[0-9A-Fa-f]{2}[^\s\"'<>]*")

_ENTROPY_CANDIDATE_RE = re.compile(
    rf"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{{{_ENTROPY_MIN_LEN},}}={{0,2}}(?![A-Za-z0-9+/_=-])"
)
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_SHA_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_LOWER_SLUG_RE = re.compile(r"^[a-z0-9-]+$")
_LOWER_PATH_RE = re.compile(r"^[a-z0-9/_.-]+$")


@dataclass(frozen=True)
class Finding:
    """Single detected secret or PII finding; never stores raw secret material."""

    kind: str
    label: str
    start: int
    end: int
    redacted_preview: str


@dataclass(frozen=True)
class SensitivityReport:
    """Result of scanning text or artifact bytes through the privacy firewall."""

    level: SensitivityLevel
    findings: list[Finding]
    redacted_text: str


def _passes_luhn(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = int(ch)
        if idx % 2 == 1:
            doubled = val * 2
            val = doubled - 9 if doubled > 9 else doubled
        total += val
    return total % 10 == 0


def _shannon_entropy(token: str) -> float:
    if not token:
        return 0.0
    length = len(token)
    counts = Counter(token)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _char_class_count(token: str) -> int:
    return (
        int(any(ch.islower() for ch in token))
        + int(any(ch.isupper() for ch in token))
        + int(any(ch.isdigit() for ch in token))
        + int(any(not ch.isalnum() for ch in token))
    )


def _is_printable_ascii(data: bytes) -> bool:
    return bool(data) and all(32 <= byte <= 126 or byte in (9, 10, 13) for byte in data)


def _collapse_single_newlines(text: str) -> tuple[str, list[int]]:
    """Collapse single line breaks (and surrounding indentation), preserving blank lines."""
    collapsed_chars: list[str] = []
    orig_indices: list[int] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in (" ", "\t"):
            j = i
            while j < n and text[j] in (" ", "\t"):
                j += 1
            if j < n and text[j] in ("\r", "\n"):
                k = j
                newline_count = 0
                while k < n and text[k] in ("\r", "\n", " ", "\t"):
                    if text[k] == "\n":
                        newline_count += 1
                    elif text[k] == "\r" and (k + 1 >= n or text[k + 1] != "\n"):
                        newline_count += 1
                    k += 1
                if newline_count >= 2:
                    collapsed_chars.append(" ")
                    orig_indices.append(j)
                i = k
                continue
            for pos in range(i, j):
                collapsed_chars.append(text[pos])
                orig_indices.append(pos)
            i = j
            continue
        if ch in ("\r", "\n"):
            k = i
            newline_count = 0
            while k < n and text[k] in ("\r", "\n", " ", "\t"):
                if text[k] == "\n":
                    newline_count += 1
                elif text[k] == "\r" and (k + 1 >= n or text[k + 1] != "\n"):
                    newline_count += 1
                k += 1
            if newline_count >= 2:
                collapsed_chars.append(" ")
                orig_indices.append(i)
            i = k
            continue
        collapsed_chars.append(ch)
        orig_indices.append(i)
        i += 1
    return "".join(collapsed_chars), orig_indices


def _scan_direct(text: str) -> list[Finding]:
    """Single-pass direct detector for secrets, PII, markers, and line-split obfuscation."""
    findings: list[Finding] = []

    for match in _PEM_RE.finditer(text):
        findings.append(
            Finding(
                kind="pem",
                label="private_key_pem",
                start=match.start(),
                end=match.end(),
                redacted_preview="PEM:***",
            )
        )

    for label, pattern, preview in _API_KEY_SPECS:
        for match in pattern.finditer(text):
            findings.append(
                Finding(
                    kind="api_key",
                    label=label,
                    start=match.start(),
                    end=match.end(),
                    redacted_preview=preview,
                )
            )

    for match in _PRIVATE_MARKER_RE.finditer(text):
        findings.append(
            Finding(
                kind="marker",
                label="private_marker",
                start=match.start(),
                end=match.end(),
                redacted_preview="marker:***",
            )
        )

    for match in _EMAIL_RE.finditer(text):
        findings.append(
            Finding(
                kind="pii",
                label="email",
                start=match.start(),
                end=match.end(),
                redacted_preview="***@***",
            )
        )

    for match in _SSN_RE.finditer(text):
        findings.append(
            Finding(
                kind="tax_id",
                label="ssn",
                start=match.start(),
                end=match.end(),
                redacted_preview="***-**-****",
            )
        )

    for match in _PAN_RE.finditer(text):
        findings.append(
            Finding(
                kind="tax_id",
                label="indian_pan",
                start=match.start(),
                end=match.end(),
                redacted_preview="PAN:***",
            )
        )

    for match in _BANK_RE.finditer(text):
        findings.append(
            Finding(
                kind="financial",
                label="bank_account",
                start=match.start(),
                end=match.end(),
                redacted_preview="ACCT:***",
            )
        )

    for match in _CARD_RE.finditer(text):
        digits = "".join(ch for ch in match.group(0) if ch.isdigit())
        if _passes_luhn(digits):
            findings.append(
                Finding(
                    kind="card",
                    label="card_number",
                    start=match.start(),
                    end=match.end(),
                    redacted_preview="CARD:***",
                )
            )

    for phone_re in (_PHONE_FORMATTED_RE, _PHONE_INTL_RE):
        for match in phone_re.finditer(text):
            digit_count = sum(1 for ch in match.group(0) if ch.isdigit())
            if 10 <= digit_count <= 15:
                findings.append(
                    Finding(
                        kind="pii",
                        label="phone_number",
                        start=match.start(),
                        end=match.end(),
                        redacted_preview="PHONE:***",
                    )
                )

    if "\n" in text or "\r" in text:
        collapsed, orig_indices = _collapse_single_newlines(text)
        line_split_specs: list[tuple[str, re.Pattern[str], str]] = [
            *list(_API_KEY_SPECS),
            ("private_marker", _PRIVATE_MARKER_RE, "marker:***"),
        ]
        for label, pattern, preview in line_split_specs:
            for match in pattern.finditer(collapsed):
                if match.start() >= len(orig_indices) or match.end() - 1 >= len(orig_indices):
                    continue
                orig_start = orig_indices[match.start()]
                orig_end = orig_indices[match.end() - 1] + 1
                original_span = text[orig_start:orig_end]
                if "\n" in original_span or "\r" in original_span:
                    findings.append(
                        Finding(
                            kind="obfuscated_secret",
                            label=f"{label}_line_split",
                            start=orig_start,
                            end=orig_end,
                            redacted_preview=preview,
                        )
                    )

    return findings


def _scan_encoded_once(text: str) -> list[Finding]:
    """Bounded single-pass decoder scanning base64, hex, and URL-encoded spans."""
    findings: list[Finding] = []
    candidates_seen = 0

    for match in _BASE64_CANDIDATE_RE.finditer(text):
        if candidates_seen >= _MAX_ENCODED_CANDIDATES:
            break
        raw = match.group(0)
        if len(raw) > _MAX_ENCODED_CANDIDATE_LEN:
            continue
        candidates_seen += 1
        stripped = raw.rstrip("=")
        if len(stripped) < _BASE64_MIN_LEN or len(stripped) % 4 == 1:
            continue
        padded = stripped + ("=" * ((4 - len(stripped) % 4) % 4))
        try:
            decoded_bytes = base64.b64decode(
                padded.replace("-", "+").replace("_", "/"),
                validate=True,
            )
        except ValueError:
            continue
        if not _is_printable_ascii(decoded_bytes):
            continue
        decoded_text = decoded_bytes.decode("ascii")
        inner_findings = _scan_direct(decoded_text)
        if inner_findings:
            findings.append(
                Finding(
                    kind="encoded_secret",
                    label=f"base64_{inner_findings[0].label}",
                    start=match.start(),
                    end=match.end(),
                    redacted_preview="b64:***",
                )
            )

    for match in _HEX_CANDIDATE_RE.finditer(text):
        if candidates_seen >= _MAX_ENCODED_CANDIDATES:
            break
        raw = match.group(0)
        if len(raw) > _MAX_ENCODED_CANDIDATE_LEN or len(raw) % 2 != 0:
            continue
        candidates_seen += 1
        try:
            decoded_bytes = bytes.fromhex(raw)
        except ValueError:
            continue
        if not _is_printable_ascii(decoded_bytes):
            continue
        decoded_text = decoded_bytes.decode("ascii")
        inner_findings = _scan_direct(decoded_text)
        if inner_findings:
            findings.append(
                Finding(
                    kind="encoded_secret",
                    label=f"hex_{inner_findings[0].label}",
                    start=match.start(),
                    end=match.end(),
                    redacted_preview="hex:***",
                )
            )

    if "%" in text:
        for match in _URL_ENCODED_RE.finditer(text):
            if candidates_seen >= _MAX_ENCODED_CANDIDATES:
                break
            raw = match.group(0)
            if len(raw) > _MAX_ENCODED_CANDIDATE_LEN:
                continue
            candidates_seen += 1
            decoded_text = urllib.parse.unquote(raw)
            if decoded_text == raw:
                continue
            raw_findings = _scan_direct(raw)
            decoded_findings = _scan_direct(decoded_text)
            raw_labels = Counter(item.label for item in raw_findings)
            decoded_labels = Counter(item.label for item in decoded_findings)
            if decoded_findings and decoded_labels != raw_labels:
                findings.append(
                    Finding(
                        kind="encoded_secret",
                        label=f"url_{decoded_findings[0].label}",
                        start=match.start(),
                        end=match.end(),
                        redacted_preview="url:***",
                    )
                )

    return findings


def _is_ignored_entropy_token(token: str) -> bool:
    if _UUID_RE.fullmatch(token) or _HEX_SHA_RE.fullmatch(token):
        return True
    if "/" in token and (_LOWER_PATH_RE.fullmatch(token) or token.count("/") >= 2):
        return True
    if _LOWER_SLUG_RE.fullmatch(token) and ("-" in token or _char_class_count(token) <= 1):
        return True
    return False


def _scan_high_entropy(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for match in _ENTROPY_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        if _is_ignored_entropy_token(token):
            continue
        if _shannon_entropy(token) >= _ENTROPY_THRESHOLD:
            findings.append(
                Finding(
                    kind="entropy",
                    label="high_entropy_token",
                    start=match.start(),
                    end=match.end(),
                    redacted_preview="ENTROPY:***",
                )
            )
    return findings


def _resolve_overlaps(findings: list[Finding]) -> list[Finding]:
    ranked = sorted(
        findings,
        key=lambda item: (_PRIORITY.get(item.kind, 99), item.start, -(item.end - item.start)),
    )
    kept: list[Finding] = []
    for candidate in ranked:
        overlaps = any(
            not (candidate.end <= existing.start or candidate.start >= existing.end)
            for existing in kept
        )
        if not overlaps:
            kept.append(candidate)
    kept.sort(key=lambda item: (item.start, item.end))
    return kept


def _redact(text: str, findings: list[Finding]) -> str:
    if not findings:
        return text
    parts: list[str] = []
    cursor = 0
    for finding in findings:
        parts.append(text[cursor : finding.start])
        parts.append(f"[REDACTED:{finding.label}]")
        cursor = finding.end
    parts.append(text[cursor:])
    return "".join(parts)


def scan_sensitivity(text: str) -> SensitivityReport:
    """Scan text for secrets, PII, obfuscated/encoded secrets, and high-entropy tokens."""
    if not text:
        return SensitivityReport(level="public", findings=[], redacted_text="")

    raw_findings: list[Finding] = []
    raw_findings.extend(_scan_direct(text))
    raw_findings.extend(_scan_encoded_once(text))
    raw_findings.extend(_scan_high_entropy(text))

    resolved = _resolve_overlaps(raw_findings)
    if not resolved:
        return SensitivityReport(level="public", findings=[], redacted_text=text)
    return SensitivityReport(
        level="sensitive",
        findings=resolved,
        redacted_text=_redact(text, resolved),
    )


def scan_artifact_bytes(
    data: bytes,
    max_bytes: int = DEFAULT_ARTIFACT_SCAN_BYTES,
) -> SensitivityReport:
    """Scan the first `max_bytes` (default 256 KB) of raw artifact bytes before cloud egress."""
    if max_bytes <= 0:
        return SensitivityReport(level="public", findings=[], redacted_text="")
    decoded = data[:max_bytes].decode("utf-8", errors="replace")
    return scan_sensitivity(decoded)
