from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from mandala_core.config import MandalaSettings
from mandala_core.contracts import (
    A2AAgentCard,
    AgentCapabilities,
    AgentManifest,
    AgentSkill,
    ApprovalRequest,
    EvalResult,
    SupportedInterface,
    TaskEnvelope,
    validate_dispatch_payload,
)
from pydantic import ValidationError

REPO_ROOT = Path(__file__).resolve().parent.parent
ENV_EXAMPLE_PATH = REPO_ROOT / ".env.example"


def test_dispatch_payload_accepts_10_keys_and_60kb_boundary() -> None:
    payload_10 = {f"k{i}": f"v{i}" for i in range(10)}
    result = validate_dispatch_payload(payload_10)
    assert result == payload_10

    max_bytes = 60 * 1024
    overhead = len(
        json.dumps({"data": ""}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    )
    boundary_payload = {"data": "a" * (max_bytes - overhead)}
    serialized = json.dumps(boundary_payload, ensure_ascii=False, separators=(",", ":")).encode(
        "utf-8"
    )
    assert len(serialized) == max_bytes
    assert validate_dispatch_payload(boundary_payload) == boundary_payload


def test_dispatch_payload_rejects_11_keys() -> None:
    payload_11 = {f"k{i}": i for i in range(11)}
    with pytest.raises(ValueError, match="10"):
        validate_dispatch_payload(payload_11)


def test_dispatch_payload_rejects_over_60kb() -> None:
    max_bytes = 60 * 1024
    overhead = len(
        json.dumps({"data": ""}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    )

    ascii_over = {"data": "a" * (max_bytes - overhead + 1)}
    with pytest.raises(ValueError, match="61440"):
        validate_dispatch_payload(ascii_over)

    # Multi-byte UTF-8: 25,000 CJK characters is < 60k chars, but 75,000 UTF-8 bytes (> 60 KB).
    multibyte_over = {"data": "\u4e2d" * 25_000}
    assert len(multibyte_over["data"]) < max_bytes
    with pytest.raises(ValueError, match="61440"):
        validate_dispatch_payload(multibyte_over)


def test_agent_card_has_supported_interfaces() -> None:
    card = A2AAgentCard(
        name="mandala-router",
        description="M.A.N.D.A.L.A. Bindu router",
        supported_interfaces=[SupportedInterface(url="https://api.example.com/a2a")],
        capabilities=AgentCapabilities(streaming=True, push_notifications=False),
        skills=[AgentSkill(id="route", name="Route", description="Route tasks", tags=["core"])],
    )
    dumped = card.model_dump(by_alias=True)
    assert "supportedInterfaces" in dumped
    assert len(dumped["supportedInterfaces"]) == 1
    assert dumped["supportedInterfaces"][0]["protocolBinding"] == "JSONRPC"
    assert dumped["supportedInterfaces"][0]["protocolVersion"] == "1.0"
    assert dumped["capabilities"]["pushNotifications"] is False
    assert dumped["capabilities"]["stateTransitionHistory"] is True

    round_trip = A2AAgentCard.model_validate(dumped)
    assert round_trip.supported_interfaces[0].protocol_binding == "JSONRPC"

    with pytest.raises(ValidationError):
        A2AAgentCard(
            name="empty-interfaces",
            description="Invalid card",
            supported_interfaces=[],
        )


def test_sensitivity_rejects_private_literal() -> None:
    base = {
        "trace_id": uuid4(),
        "task_id": uuid4(),
        "idempotency_key": "idem-1",
        "objective": "Summarize public README",
        "expected_output": "Bullet summary",
    }
    for valid in ("public", "internal", "sensitive"):
        env = TaskEnvelope(**base, sensitivity=valid)  # type: ignore[arg-type]
        assert env.sensitivity == valid

    with pytest.raises(ValidationError):
        TaskEnvelope(**base, sensitivity="private")  # type: ignore[arg-type]


def test_agent_manifest_rejects_invalid_slug_and_tier() -> None:
    valid_manifest = AgentManifest(
        id="research-scout-1",
        version=1,
        source="public",
        status="ACTIVE",
        domain="research",
        tier_hint=2,
        description="Finds references",
        expected_output_hint="Markdown summary",
    )
    assert valid_manifest.model_alias == "mandala-fast"

    for bad_id in ("Bad_Slug", "-starts-with-dash", "has space", ""):
        with pytest.raises(ValidationError):
            AgentManifest(
                id=bad_id,
                version=1,
                source="public",
                status="ACTIVE",
                domain="research",
                description="desc",
                expected_output_hint="hint",
            )

    for bad_tier in (0, 5):
        with pytest.raises(ValidationError):
            AgentManifest(
                id="valid-slug",
                version=1,
                source="public",
                status="ACTIVE",
                domain="research",
                tier_hint=bad_tier,
                description="desc",
                expected_output_hint="hint",
            )


def test_approval_request_and_eval_result_models() -> None:
    approval = ApprovalRequest(
        approval_id=uuid4(),
        task_id=uuid4(),
        kind="sensitive_egress",
        redacted_preview="Send summary to external webhook",
    )
    assert approval.decision == "pending"

    eval_res = EvalResult(
        eval_id=uuid4(),
        agent_id="research-scout-1",
        version=1,
        suite="core-smoke",
        score=0.92,
        baseline_score=0.85,
        security_pass=True,
        cost_tokens=1200,
    )
    assert eval_res.score == pytest.approx(0.92)


def test_settings_defaults_and_secret_repr_redacted() -> None:
    secret_values: dict[str, Any] = {
        "database_url_pooled": "postgresql://u:SUPER_SECRET_DB_PASS@host/db",
        "database_url_direct": "postgresql://u:SUPER_SECRET_DIRECT_PASS@host/db",
        "r2_access_key_id": "R2_KEY_SECRET_123",
        "r2_secret_access_key": "R2_SECRET_ACCESS_456",
        "tunnel_token": "TUNNEL_SECRET_789",
        "cf_access_client_id": "CF_CLIENT_ID_SECRET",
        "cf_access_client_secret": "CF_CLIENT_SECRET_XYZ",
        "turnstile_secret": "TURNSTILE_SECRET_ABC",
        "gh_dispatch_token": "GH_DISPATCH_SECRET_DEF",
        "gh_vault_commit_token": "GH_VAULT_SECRET_GHI",
        "otel_exporter_otlp_headers": "Authorization=Basic SECRET_OTEL_TOKEN",
        "bifrost_admin_password": "BIFROST_ADMIN_SECRET_PW",
        "gemini_api_key": "GEMINI_SECRET_KEY_111",
        "groq_api_key": "GROQ_SECRET_KEY_222",
        "nvidia_api_key": "NVIDIA_SECRET_KEY_333",
        "cf_workers_ai_token": "CF_WORKERS_SECRET_444",
        "openrouter_api_key": "OPENROUTER_SECRET_555",
        "vk_bindu_router": "VK_BINDU_SECRET_666",
        "vk_worker_readonly": "VK_READONLY_SECRET_777",
        "vk_worker_factory": "VK_FACTORY_SECRET_888",
        "vk_public_demo": "VK_DEMO_SECRET_999",
        "callback_hmac_secret": "CALLBACK_HMAC_SECRET_AAA",
        "bindu_demo_secret": "BINDU_DEMO_SECRET_BBB",
        "telegram_bot_token": "TELEGRAM_SECRET_CCC",
    }
    settings = MandalaSettings(**secret_values)
    assert settings.gcp_region == "us-central1"
    assert settings.bifrost_mode == "gateway"
    assert settings.embedding_dim == 768
    assert settings.demo_sandbox_enabled is True
    assert settings.enable_telegram is False
    assert settings.enable_discord is False

    rendered_repr = repr(settings)
    rendered_str = str(settings)
    for secret in secret_values.values():
        assert secret not in rendered_repr
        assert secret not in rendered_str


def test_settings_parses_allowed_origins_list() -> None:
    empty = MandalaSettings(allowed_origins="")
    assert empty.allowed_origins_list == []

    multi = MandalaSettings(
        allowed_origins=" https://mandala.pages.dev , https://demo.example.com, "
    )
    assert multi.allowed_origins_list == [
        "https://mandala.pages.dev",
        "https://demo.example.com",
    ]


def test_settings_includes_all_env_example_keys() -> None:
    assert ENV_EXAMPLE_PATH.is_file(), f"Missing {ENV_EXAMPLE_PATH}"
    keys: list[str] = []
    for raw_line in ENV_EXAMPLE_PATH.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _ = line.split("=", 1)
        keys.append(key.strip())

    assert keys, "Expected env keys in .env.example"
    fields = MandalaSettings.model_fields
    missing = [key for key in keys if key.lower() not in fields]
    assert missing == [], f"Keys missing from MandalaSettings: {missing}"
