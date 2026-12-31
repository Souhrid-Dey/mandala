"""Environment-backed runtime configuration for M.A.N.D.A.L.A."""

from __future__ import annotations

from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class MandalaSettings(BaseSettings):
    """Typed configuration covering all keys in `.env.example`.

    Secret fields use `repr=False` so `repr(settings)` and `str(settings)` never expose
    credentials in logs or tracebacks.
    """

    model_config = SettingsConfigDict(env_file=None, extra="ignore", case_sensitive=False)

    # Cloud / DB / Storage
    gcp_project_id: str = ""
    gcp_region: str = "us-central1"
    database_url_pooled: str = Field(default="", repr=False)
    database_url_direct: str = Field(default="", repr=False)
    dbos_system_database_url: str = "sqlite:///data/dbos_sys.sqlite"
    r2_endpoint: str = ""
    r2_bucket: str = "mandala-artifacts"
    r2_access_key_id: str = Field(default="", repr=False)
    r2_secret_access_key: str = Field(default="", repr=False)

    # Cloudflare Tunnel / Access / Turnstile
    tunnel_token: str = Field(default="", repr=False)
    cf_access_client_id: str = Field(default="", repr=False)
    cf_access_client_secret: str = Field(default="", repr=False)
    cf_access_team_domain: str = ""
    cf_access_aud: str = ""
    turnstile_site_key: str = ""
    turnstile_secret: str = Field(default="", repr=False)
    demo_sandbox_enabled: bool = True

    # GitHub Dual-Repo & Dispatch
    gh_owner: str = ""
    gh_public_repo: str = "mandala"
    gh_vault_repo: str = "mandala-vault"
    gh_dispatch_token: str = Field(default="", repr=False)
    gh_vault_commit_token: str = Field(default="", repr=False)

    # Observability
    otel_exporter_otlp_endpoint: str = ""
    otel_exporter_otlp_headers: str = Field(default="", repr=False)
    otel_traces_sampler_arg: float = 1.0

    # LLM Providers & Bifrost Gateway
    bifrost_mode: Literal["gateway", "in_process"] = "gateway"
    bifrost_url: str = "http://bifrost:8080"
    bifrost_external_url: str = ""
    bifrost_admin_user: str = "admin"
    bifrost_admin_password: str = Field(default="", repr=False)
    gemini_api_key: str = Field(default="", repr=False)
    groq_api_key: str = Field(default="", repr=False)
    nvidia_api_key: str = Field(default="", repr=False)
    cf_account_id: str = ""
    cf_workers_ai_token: str = Field(default="", repr=False)
    openrouter_api_key: str = Field(default="", repr=False)
    vk_bindu_router: str = Field(default="", repr=False)
    vk_worker_readonly: str = Field(default="", repr=False)
    vk_worker_factory: str = Field(default="", repr=False)
    vk_public_demo: str = Field(default="", repr=False)
    embedding_dim: int = Field(default=768, ge=1)

    # Internal Security & Local Ollama
    callback_hmac_secret: str = Field(default="", repr=False)
    bindu_demo_secret: str = Field(default="", repr=False)
    allowed_origins: str = ""
    ollama_base_url: str = "http://10.8.0.2:11434"
    ollama_model: str = "qwen2.5:7b"

    # Optional Channels
    enable_telegram: bool = False
    telegram_bot_token: str = Field(default="", repr=False)
    telegram_owner_chat_id: str = ""
    enable_discord: bool = False
    discord_public_key: str = ""
    discord_app_id: str = ""

    @property
    def allowed_origins_list(self) -> list[str]:
        """Return comma-separated `allowed_origins` stripped of whitespace and empty entries."""
        return [origin.strip() for origin in self.allowed_origins.split(",") if origin.strip()]
