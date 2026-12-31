"""Core Pydantic contracts, shared enum aliases, and A2A v1.0 models for M.A.N.D.A.L.A."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator

SensitivityLevel = Literal["public", "internal", "sensitive"]
ExecutionLane = Literal["inline", "cloudrun", "gha_public", "gha_private", "ollama"]
TaskStatus = Literal[
    "PENDING",
    "RUNNING",
    "AWAITING_APPROVAL",
    "COMPLETED",
    "FAILED",
    "CANCELLED",
]
ApprovalKind = Literal[
    "sensitive_egress",
    "destructive_tool",
    "factory_promote",
    "gods_eye_injection",
]
ApprovalDecision = Literal["pending", "approved", "rejected"]
AgentSource = Literal["public", "vault", "factory"]
AgentStatus = Literal["DRAFT", "ACTIVE", "ARCHIVED"]
QuotaScope = Literal["owner", "public_demo"]

DISPATCH_MAX_KEYS = 10
DISPATCH_MAX_BYTES = 60 * 1024  # 61,440 bytes: headroom under GitHub's 64 KB dispatch limit.


class TaskEnvelope(BaseModel):
    """Canonical task delegation payload shared across router, DBOS, and workers."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    trace_id: UUID
    task_id: UUID
    parent_task_id: UUID | None = None
    idempotency_key: str = Field(min_length=1)
    objective: str = Field(min_length=1)
    expected_output: str
    sensitivity: SensitivityLevel
    max_depth: int = Field(default=3, ge=0, le=5)
    max_steps: int = Field(default=10, ge=1, le=50)
    council_mode: bool = False
    artifact_uris: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("idempotency_key", "objective")
    @classmethod
    def _reject_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("value must not be blank")
        return value


class AgentManifest(BaseModel):
    """Declarative specification for an agent stored in the registry."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]*$")
    version: int = Field(ge=1)
    source: AgentSource
    status: AgentStatus
    domain: str = Field(min_length=1)
    tier_hint: int = Field(default=2, ge=1, le=4)
    description: str
    capabilities: list[str] = Field(default_factory=list)
    allowed_tools: list[str] = Field(default_factory=list)
    model_alias: str = "mandala-fast"
    requires_sandbox: bool = False
    requires_approval_tools: list[str] = Field(default_factory=list)
    expected_output_hint: str
    max_context_tokens: int = Field(default=6000, ge=256, le=128000)


class ApprovalRequest(BaseModel):
    """Human-in-the-loop approval record matching `approval_requests`."""

    model_config = ConfigDict(extra="forbid")

    approval_id: UUID
    task_id: UUID
    kind: ApprovalKind
    redacted_preview: str | None = None
    diff_payload: dict[str, Any] | None = None
    decision: ApprovalDecision = "pending"
    decided_by: str | None = None
    expires_at: datetime | None = None
    decided_at: datetime | None = None


class EvalResult(BaseModel):
    """Evaluation run outcome matching `agent_evals`."""

    model_config = ConfigDict(extra="forbid")

    eval_id: UUID
    agent_id: str
    version: int = Field(ge=1)
    suite: str
    score: float
    baseline_score: float | None = None
    security_pass: bool
    cost_tokens: int = Field(default=0, ge=0)
    created_at: datetime | None = None


class SupportedInterface(BaseModel):
    """A2A v1.0 protocol binding endpoint declaration."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    url: str
    protocol_binding: str = Field(
        default="JSONRPC",
        validation_alias=AliasChoices("protocol_binding", "protocolBinding"),
        serialization_alias="protocolBinding",
    )
    protocol_version: str = Field(
        default="1.0",
        validation_alias=AliasChoices("protocol_version", "protocolVersion"),
        serialization_alias="protocolVersion",
    )


class AgentCapabilities(BaseModel):
    """A2A v1.0 advertised capability flags."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    streaming: bool = False
    push_notifications: bool = Field(
        default=False,
        validation_alias=AliasChoices("push_notifications", "pushNotifications"),
        serialization_alias="pushNotifications",
    )
    state_transition_history: bool = Field(
        default=True,
        validation_alias=AliasChoices("state_transition_history", "stateTransitionHistory"),
        serialization_alias="stateTransitionHistory",
    )


class AgentSkill(BaseModel):
    """A2A v1.0 skill metadata entry."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    id: str
    name: str
    description: str
    tags: list[str] = Field(default_factory=list)


class A2AAgentCard(BaseModel):
    """A2A v1.0 agent discovery card."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    name: str
    description: str
    supported_interfaces: list[SupportedInterface] = Field(
        min_length=1,
        validation_alias=AliasChoices("supported_interfaces", "supportedInterfaces"),
        serialization_alias="supportedInterfaces",
    )
    capabilities: AgentCapabilities = Field(default_factory=AgentCapabilities)
    skills: list[AgentSkill] = Field(default_factory=list)


def validate_dispatch_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate GitHub dispatch payload limits (<= 10 top-level keys, <= 60 KB UTF-8 JSON)."""
    if len(payload) > DISPATCH_MAX_KEYS:
        raise ValueError(
            f"Dispatch payload has {len(payload)} keys; maximum allowed is {DISPATCH_MAX_KEYS}."
        )
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(encoded) > DISPATCH_MAX_BYTES:
        raise ValueError(
            f"Dispatch payload is {len(encoded)} UTF-8 bytes; "
            f"maximum allowed is {DISPATCH_MAX_BYTES}."
        )
    return dict(payload)
