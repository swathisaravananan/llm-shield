"""Proxy and application configuration."""

from __future__ import annotations

from enum import Enum
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings


class LLMProvider(str, Enum):
    OPENAI = "openai"
    ANTHROPIC = "anthropic"
    CUSTOM = "custom"


class Settings(BaseSettings):
    """Global application settings, loadable from environment variables."""

    # Proxy
    proxy_host: str = "0.0.0.0"
    proxy_port: int = 8080
    target_provider: LLMProvider = LLMProvider.ANTHROPIC
    target_base_url: str = "https://api.anthropic.com"
    target_api_key: str = ""

    # Anthropic (used by attack generator & semantic guardrails)
    anthropic_api_key: str = ""
    anthropic_model: str = "claude-sonnet-4-20250514"

    # Guardrails
    enable_guardrails: bool = True
    policy_dir: Path = Path("policies")

    # Rate limiting
    rate_limit_rpm: int = 60
    rate_limit_tpm: int = 100_000

    # Demo mode — use mock LLM responses instead of real API calls
    demo_mode: bool = False

    # Dashboard
    dashboard_enabled: bool = True

    # Logging
    log_level: str = "INFO"
    log_dir: Path = Path("logs")

    model_config = {"env_prefix": "LLM_SHIELD_", "env_file": ".env"}


settings = Settings()
