"""Deterministic lifecycle hooks enforcing privacy, taint, quota, and tool safety."""

from __future__ import annotations

import re
import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Protocol

from pydantic import BaseModel, ValidationError

from mandala_core.contracts import AgentManifest, QuotaScope, SensitivityLevel, TaskEnvelope
from mandala_core.privacy import scan_sensitivity

MAX_TOOL_OUTPUT_BYTES = 32 * 1024  # 32,768 bytes.
_TRUNCATED_MARKER = "\n[TRUNCATED]"
_UNTRUSTED_CLOSE_RE = re.compile(r"(?i)</\s*untrusted")


class QuotaChecker(Protocol):
    """Decoupled quota guard protocol consulted before LLM calls."""

    async def check_allowed(self, provider: str, scope: QuotaScope, est_tokens: int) -> bool:
        """Return True if the call is allowed under current quota limits."""
        ...


class HookViolationError(Exception):
    """Raised when a deterministic lifecycle hook blocks an action."""

    def __init__(self, hook: str, reason: str, message: str | None = None) -> None:
        self.hook = hook
        self.reason = reason
        super().__init__(message or f"{hook}: {reason}")


@dataclass
class HookContext:
    """Mutable execution state passed across lifecycle hooks for a single task step."""

    task: TaskEnvelope
    manifest: AgentManifest
    scope: QuotaScope = "owner"
    provider: str = "gemini"
    est_tokens: int = 0
    tainted_sensitive: bool = False
    ollama_online: bool = False
    approved_tools: frozenset[str] = frozenset()
    quota_checker: QuotaChecker | None = None
    blob_offloader: Callable[[str, bytes], Awaitable[str]] | None = None
    memory_sensitivity: SensitivityLevel | None = None


def sanitize_summary(text: str) -> str:
    """Redact any sensitive material before persisting summaries, logs, or telemetry spans."""
    report = scan_sensitivity(text)
    if report.level == "sensitive":
        return report.redacted_text
    return text


def _truncate_utf8(raw_bytes: bytes, max_bytes: int) -> str:
    marker_bytes = _TRUNCATED_MARKER.encode("utf-8")
    keep = max(0, max_bytes - len(marker_bytes))
    head = raw_bytes[:keep].decode("utf-8", errors="ignore")
    return f"{head}{_TRUNCATED_MARKER}"


class HookPipeline:
    """ECC-inspired deterministic pre/post hooks for LLM calls, tools, and completion."""

    async def pre_llm(self, ctx: HookContext, prompt: str) -> str:
        """Enforce privacy taint rules, quota limits, and context token cap prior to LLM call."""
        report = scan_sensitivity(prompt)
        if report.level == "sensitive" or ctx.memory_sensitivity == "sensitive":
            ctx.tainted_sensitive = True

        is_sensitive = ctx.tainted_sensitive or ctx.task.sensitivity == "sensitive"
        if is_sensitive and ctx.task.council_mode:
            raise HookViolationError("pre_llm", "sensitive_council_blocked")
        if is_sensitive and ctx.scope == "public_demo":
            raise HookViolationError("pre_llm", "sensitive_public_demo_blocked")
        if ctx.memory_sensitivity == "sensitive" and ctx.provider != "ollama":
            raise HookViolationError("pre_llm", "sensitive_memory_cloud_blocked")
        if ctx.scope == "public_demo" and ctx.memory_sensitivity not in (None, "public"):
            raise HookViolationError("pre_llm", "non_public_memory_in_public_demo")
        if is_sensitive and ctx.provider != "ollama":
            raise HookViolationError("pre_llm", "sensitive_requires_local_or_approval")

        if len(prompt) // 4 > ctx.manifest.max_context_tokens:
            raise HookViolationError("pre_llm", "context_token_cap_exceeded")

        if ctx.quota_checker is not None:
            allowed = await ctx.quota_checker.check_allowed(
                ctx.provider, ctx.scope, ctx.est_tokens
            )
            if not allowed:
                raise HookViolationError("pre_llm", "quota_exceeded")

        return prompt

    async def pre_tool(self, ctx: HookContext, tool_name: str, args: dict[str, Any]) -> None:
        """Enforce manifest allowlist, sensitive web_fetch block, and human approval gates."""
        del args
        if tool_name not in ctx.manifest.allowed_tools:
            raise HookViolationError("pre_tool", f"tool_not_allowed:{tool_name}")
        if tool_name == "web_fetch" and (
            ctx.tainted_sensitive or ctx.task.sensitivity == "sensitive"
        ):
            raise HookViolationError("pre_tool", "web_fetch_blocked_on_sensitive")
        if (
            tool_name in ctx.manifest.requires_approval_tools
            and tool_name not in ctx.approved_tools
        ):
            raise HookViolationError("pre_tool", f"approval_required:{tool_name}")

    async def post_tool(
        self,
        ctx: HookContext,
        tool_name: str,
        output: str,
        *,
        untrusted: bool = False,
        nonce: str | None = None,
    ) -> str:
        """Scan tool output for sensitivity, offload/truncate >32 KB, and wrap untrusted data."""
        report = scan_sensitivity(output)
        if report.level == "sensitive":
            ctx.tainted_sensitive = True

        raw_bytes = output.encode("utf-8")
        if len(raw_bytes) > MAX_TOOL_OUTPUT_BYTES:
            if ctx.blob_offloader is not None:
                uri = await ctx.blob_offloader(tool_name, raw_bytes)
                result = f"[OFFLOADED tool={tool_name} bytes={len(raw_bytes)} uri={uri}]"
            else:
                result = _truncate_utf8(raw_bytes, MAX_TOOL_OUTPUT_BYTES)
        else:
            result = output

        if untrusted:
            tag_nonce = nonce or secrets.token_hex(8)
            escaped = _UNTRUSTED_CLOSE_RE.sub("&lt;/untrusted", result)
            return f"<untrusted_{tag_nonce}>\n{escaped}\n</untrusted_{tag_nonce}>"

        return result

    async def pre_complete(
        self,
        ctx: HookContext,
        output_text: str,
        output_model: type[BaseModel] | None = None,
    ) -> str:
        """Validate optional output schema and redact leaked secrets before returning/storing."""
        if output_model is not None:
            try:
                output_model.model_validate_json(output_text)
            except ValidationError as exc:
                raise HookViolationError(
                    "pre_complete", f"invalid_output_schema:{exc.title}"
                ) from None

        report = scan_sensitivity(output_text)
        if report.level == "sensitive":
            ctx.tainted_sensitive = True
            return report.redacted_text
        return output_text
