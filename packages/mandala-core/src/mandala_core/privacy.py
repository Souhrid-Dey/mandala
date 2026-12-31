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

_INLINE_BREAK_SEP = r"[ \t]*(?:\r?\n|\r)[ \t]*"
_INLINE_BREAK_OPT = rf"(?:{_INLINE_BREAK_SEP})?"
_INLINE_BREAK_RE = re.compile(_INLINE_BREAK_SEP)
_MAX_LINE_SPLIT_BREAKS = 32


def _build_line_split_api_specs() -> tuple[tuple[str, re.Pattern[str], re.Pattern[str], str], ...]:
    definitions: tuple[tuple[str, str, str, re.Pattern[str], str], ...] = (
        ("google_api_key", "AIza", r"[0-9A-Za-z_-]", _API_KEY_SPECS[0][1], "AIza***"),
        ("aq_api_key", "AQ.", r"[0-9A-Za-z_-]", _API_KEY_SPECS[1][1], "AQ.***"),
        ("groq_api_key", "gsk_", r"[0-9A-Za-z]", _API_KEY_SPECS[2][1], "gsk_***"),
        ("nvidia_api_key", "nvapi-", r"[0-9A-Za-z_-]", _API_KEY_SPECS[3][1], "nvapi-***"),
        ("cloudflare_api_token", "cfut_", r"[0-9A-Za-z_-]", _API_KEY_SPECS[4][1], "cfut_***"),
        ("sk_api_key", "sk-", r"[0-9A-Za-z_-]", _API_KEY_SPECS[5][1], "sk-***"),
        ("github_token", "ghp_", r"[0-9A-Za-z]", _API_KEY_SPECS[6][1], "ghp_***"),
        ("github_pat", "github_pat_", r"[0-9A-Za-z_]", _API_KEY_SPECS[7][1], "github_pat_***"),
        ("aws_access_key", "AKIA", r"[0-9A-Z]", _API_KEY_SPECS[8][1], "AKIA***"),
    )
    specs: list[tuple[str, re.Pattern[str], re.Pattern[str], str]] = []
    for label, prefix, charset, strict_re, preview in definitions:
        breakable_prefix = _INLINE_BREAK_OPT.join(re.escape(ch) for ch in prefix)
        split_re = re.compile(
            rf"(?<![A-Za-z0-9]){breakable_prefix}{_INLINE_BREAK_OPT}"
            rf"{charset}+(?:{_INLINE_BREAK_SEP}{charset}+){{0,{_MAX_LINE_SPLIT_BREAKS}}}"
        )
        specs.append((label, strict_re, split_re, preview))
    return tuple(specs)


_LINE_SPLIT_API_SPECS = _build_line_split_api_specs()
_LINE_SPLIT_PRIVATE_RE = re.compile(
    _INLINE_BREAK_OPT.join(re.escape(ch) for ch in "[PRIVATE]"),
    re.IGNORECASE,
)

_BASE64_CANDIDATE_RE = re.compile(
    rf"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{{{_BASE64_MIN_LEN},}}={{0,2}}(?![A-Za-z0-9+/_-])"
)
_HEX_CANDIDATE_RE = re.compile(rf"(?<![0-9A-Fa-f])[0-9A-Fa-f]{{{_HEX_MIN_LEN},}}(?![0-9A-Fa-f])")
_NON_WS_CHUNK_RE = re.compile(r"[^\s\"'<>]+")
_PCT_HEX_RE = re.compile(r"%[0-9A-Fa-f]{2}")

_ENTROPY_CANDIDATE_RE = re.compile(
    rf"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{{{_ENTROPY_MIN_LEN},}}={{0,2}}(?![A-Za-z0-9+/_=-])"
)
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_SHA_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_LOWER_SLUG_RE = re.compile(r"^[a-z0-9-]+$")
_LOWER_PATH_RE = re.compile(r"^[a-z0-9/_.-]+$")
_SNAKE_OR_KEBAB_WORDS_RE = re.compile(r"^[a-z]+(?:[_-][a-z]+)+$")
_SHORT_LOWER_WORD_RE = re.compile(r"^[a-z]{1,12}$")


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


def _scan_direct_core(text: str) -> list[Finding]:
    """Single-line direct detector for secrets, PII, markers, cards, and tax/bank IDs."""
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

    return findings


def _extract_segments(text: str, start: int, end: int) -> list[tuple[int, int, str]]:
    """Split a match span into `(start, end, segment_text)` parts across line breaks."""
    raw = text[start:end]
    segments: list[tuple[int, int, str]] = []
    cursor = 0
    for sep in _INLINE_BREAK_RE.finditer(raw):
        segments.append((start + cursor, start + sep.start(), raw[cursor : sep.start()]))
        cursor = sep.end()
    segments.append((start + cursor, end, raw[cursor:]))
    return segments


def _is_standalone_continuation(
    text: str,
    seg: str,
    seg_start: int,
    seg_end: int,
    first_seg_start: int,
    existing_spans: list[tuple[int, int]],
) -> bool:
    """Allow extending a complete line-1 key only onto standalone non-secret continuations."""
    if not any(ch.isalnum() for ch in seg) or _SHORT_LOWER_WORD_RE.fullmatch(seg):
        return False
    pos = seg_end
    length = len(text)
    while pos < length and text[pos] in (" ", "\t"):
        pos += 1
    if pos < length and text[pos] not in ("\r", "\n"):
        return False
    for span_start, span_end in existing_spans:
        if span_start > first_seg_start and span_start < seg_end and seg_start < span_end:
            return False
    return True


def _scan_line_split(text: str, existing_spans: list[tuple[int, int]]) -> list[Finding]:
    """Detect line-split API keys and `[PRIVATE]` markers without swallowing unrelated line 2."""
    if "\n" not in text and "\r" not in text:
        return []
    findings: list[Finding] = []
    for label, strict_re, split_re, preview in _LINE_SPLIT_API_SPECS:
        for match in split_re.finditer(text):
            segments = _extract_segments(text, match.start(), match.end())
            if len(segments) < 2:
                continue
            first_start = segments[0][0]
            acc_parts = [segments[0][2]]
            end_pos = segments[0][1]
            for seg_start, seg_end, seg_text in segments[1:]:
                if strict_re.fullmatch("".join(acc_parts)) and not _is_standalone_continuation(
                    text, seg_text, seg_start, seg_end, first_start, existing_spans
                ):
                    break
                acc_parts.append(seg_text)
                end_pos = seg_end
            if end_pos == segments[0][1]:
                continue
            collapsed = "".join(acc_parts)
            if strict_re.fullmatch(collapsed):
                findings.append(
                    Finding(
                        kind="obfuscated_secret",
                        label=f"{label}_line_split",
                        start=first_start,
                        end=end_pos,
                        redacted_preview=preview,
                    )
                )
    for match in _LINE_SPLIT_PRIVATE_RE.finditer(text):
        original_span = match.group(0)
        if "\n" in original_span or "\r" in original_span:
            findings.append(
                Finding(
                    kind="obfuscated_secret",
                    label="private_marker_line_split",
                    start=match.start(),
                    end=match.end(),
                    redacted_preview="marker:***",
                )
            )
    return findings


def _scan_direct(text: str) -> list[Finding]:
    """Single-pass direct detector including line-split obfuscation (for decoded payloads)."""
    core = _scan_direct_core(text)
    if "\n" not in text and "\r" not in text:
        return core
    return [*core, *_scan_line_split(text, [(item.start, item.end) for item in core])]


def _trim_incomplete_pct(value: str) -> str:
    if len(value) >= 1 and value[-1] == "%":
        return value[:-1]
    if len(value) >= 2 and value[-2] == "%":
        return value[:-2]
    return value


def _should_skip_b64_budget(raw: str) -> bool:
    if _UUID_RE.fullmatch(raw) or _HEX_SHA_RE.fullmatch(raw):
        return True
    if _SNAKE_OR_KEBAB_WORDS_RE.fullmatch(raw):
        return True
    if len(set(raw)) < 4:
        return True
    return False


def _scan_encoded_once(text: str) -> list[Finding]:
    """Bounded single-pass decoder with per-decoder budgets and aligned prefix slicing."""
    findings: list[Finding] = []

    b64_seen = 0
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        if b64_seen >= _MAX_ENCODED_CANDIDATES:
            break
        raw = match.group(0)
        if _should_skip_b64_budget(raw):
            continue
        b64_seen += 1
        raw_to_scan = (
            raw[: (_MAX_ENCODED_CANDIDATE_LEN // 4) * 4]
            if len(raw) > _MAX_ENCODED_CANDIDATE_LEN
            else raw
        )
        stripped = raw_to_scan.rstrip("=")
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

    hex_seen = 0
    for match in _HEX_CANDIDATE_RE.finditer(text):
        if hex_seen >= _MAX_ENCODED_CANDIDATES:
            break
        raw = match.group(0)
        if len(raw) > _MAX_ENCODED_CANDIDATE_LEN:
            raw_to_scan = raw[: (_MAX_ENCODED_CANDIDATE_LEN // 2) * 2]
        elif len(raw) % 2 != 0:
            continue
        else:
            raw_to_scan = raw
        hex_seen += 1
        try:
            decoded_bytes = bytes.fromhex(raw_to_scan)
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
        url_seen = 0
        for match in _NON_WS_CHUNK_RE.finditer(text):
            if url_seen >= _MAX_ENCODED_CANDIDATES:
                break
            raw = match.group(0)
            if "%" not in raw or not _PCT_HEX_RE.search(raw):
                continue
            url_seen += 1
            raw_to_scan = (
                _trim_incomplete_pct(raw[:_MAX_ENCODED_CANDIDATE_LEN])
                if len(raw) > _MAX_ENCODED_CANDIDATE_LEN
                else raw
            )
            decoded_text = urllib.parse.unquote(raw_to_scan)
            if decoded_text == raw_to_scan:
                continue
            raw_findings = _scan_direct(raw_to_scan)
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
    if "/" in token and _LOWER_PATH_RE.fullmatch(token):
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
    """Merge overlapping spans into disjoint unions so no secret tail is ever dropped."""
    if not findings:
        return []
    ordered = sorted(findings, key=lambda item: (item.start, -(item.end - item.start)))
    merged: list[Finding] = [ordered[0]]
    for candidate in ordered[1:]:
        prev = merged[-1]
        if candidate.start < prev.end:
            winner = (
                prev
                if _PRIORITY.get(prev.kind, 99) <= _PRIORITY.get(candidate.kind, 99)
                else candidate
            )
            merged[-1] = Finding(
                kind=winner.kind,
                label=winner.label,
                start=prev.start,
                end=max(prev.end, candidate.end),
                redacted_preview=winner.redacted_preview,
            )
        else:
            merged.append(candidate)
    return merged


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

    core_findings = _scan_direct_core(text)
    encoded_findings = _scan_encoded_once(text)
    existing_spans = [(item.start, item.end) for item in core_findings]
    existing_spans.extend((item.start, item.end) for item in encoded_findings)
    line_split_findings = _scan_line_split(text, existing_spans)
    entropy_findings = _scan_high_entropy(text)

    resolved = _resolve_overlaps(
        [*core_findings, *encoded_findings, *line_split_findings, *entropy_findings]
    )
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
