"""Central configuration loaded from environment variables / .env file."""

from __future__ import annotations

from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ── HuggingFace / Kimi 2.5 
    # Token for HuggingFace Inference API (or private models)
    hf_token: str = Field(default="", alias="HF_TOKEN")

    # HuggingFace model repo ID — Kimi 2.5 open-source release
    # Common values:
    #   moonshotai/Kimi-VL-A3B-Instruct
    #   moonshotai/Kimi-K1.5-Thinking-Preview
    #   moonshotai/Kimi-1.5-Chat
    kimi_model: str = Field(
        default="moonshotai/Kimi-K1.5-Thinking-Preview", alias="KIMI_MODEL"
    )

    # HuggingFace Inference API base URL (override to point at a local TGI/vLLM)
    hf_api_base: str = Field(
        default="https://api-inference.huggingface.co",
        alias="HF_API_BASE",
    )

    # Whether to run the model locally via transformers (requires GPU / enough RAM)
    kimi_local: bool = Field(default=False, alias="KIMI_LOCAL")

    kimi_temperature: float = Field(default=0.3, alias="KIMI_TEMPERATURE")
    kimi_max_tokens: int = Field(default=4096, alias="KIMI_MAX_TOKENS")

    # Backend
    backend_host: str = Field(default="0.0.0.0", alias="BACKEND_HOST")
    backend_port: int = Field(default=8000, alias="BACKEND_PORT")

    # Model Server 
    model_server_host: str = Field(default="0.0.0.0", alias="MODEL_SERVER_HOST")
    model_server_port: int = Field(default=8001, alias="MODEL_SERVER_PORT")

    # Rate Limiting 
    rate_limit_analysis_per_minute: int = Field(
        default=10, alias="RATE_LIMIT_ANALYSIS_PER_MINUTE"
    )
    rate_limit_global_per_minute: int = Field(
        default=60, alias="RATE_LIMIT_GLOBAL_PER_MINUTE"
    )
    rate_limit_burst: int = Field(default=5, alias="RATE_LIMIT_BURST")
    redis_url: str = Field(default="", alias="REDIS_URL")

    # Security 
    secret_key: str = Field(
        default="change-me-in-production", alias="SECRET_KEY"
    )
    allowed_origins: List[str] = Field(
        default=["http://localhost:3000", "http://localhost:8000", "http://127.0.0.1:8000"],
        alias="ALLOWED_ORIGINS",
    )

    # Optional API keys 
    shodan_api_key: str = Field(default="", alias="SHODAN_API_KEY")
    nvd_api_key: str = Field(default="", alias="NVD_API_KEY")

    # Logging 
    log_level: str = Field(default="INFO", alias="LOG_LEVEL")

    # Compatibility alias 
    @property
    def has_kimi_key(self) -> bool:
        """True if HF token is set (or running locally with no auth needed)."""
        return bool(self.hf_token) or self.kimi_local

    @property
    def has_shodan(self) -> bool:
        return bool(self.shodan_api_key)


settings = Settings()
