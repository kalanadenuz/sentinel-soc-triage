"""Runtime configuration and provider selection."""

from __future__ import annotations

import os
from dataclasses import dataclass
from enum import Enum

from dotenv import load_dotenv

load_dotenv()


class Provider(str, Enum):
    DEMO = "demo"
    OLLAMA = "ollama"
    GROQ = "groq"
    GEMINI = "gemini"
    OPENROUTER = "openrouter"


PROVIDER_LABELS: dict[Provider, str] = {
    Provider.DEMO: "Demo (cached runs)",
    Provider.OLLAMA: "Ollama (local)",
    Provider.GROQ: "Groq (free API)",
    Provider.GEMINI: "Gemini (free API)",
    Provider.OPENROUTER: "OpenRouter (free API)",
}

DEFAULT_MODELS: dict[Provider, str] = {
    Provider.DEMO: "cached-sample-v1",
    Provider.OLLAMA: "llama3:latest",
    Provider.GROQ: "llama-3.3-70b-versatile",
    Provider.GEMINI: "gemini-2.0-flash",
    Provider.OPENROUTER: "meta-llama/llama-3.3-70b-instruct:free",
}


def _read_secret(key: str, default: str = "") -> str:
    """Read config from env vars or Streamlit secrets when available."""
    val = os.getenv(key)
    if val:
        return val.strip()
    try:
        import streamlit as st

        if key in st.secrets:
            return str(st.secrets[key]).strip()
    except Exception:
        pass
    return default


@dataclass(frozen=True)
class RuntimeConfig:
    provider: Provider
    model: str
    temperature: float = 0.2
    num_predict: int = 512
    num_ctx: int = 4096
    ollama_base_url: str = "http://localhost:11434"
    api_key: str = ""
    audit_db_path: str = "data/audit.db"


def load_config(
    provider_override: str | None = None,
    model_override: str | None = None,
    api_key_override: str | None = None,
) -> RuntimeConfig:
    """Build runtime configuration from env/secrets with optional UI overrides."""
    raw_provider = (provider_override or _read_secret("LLM_PROVIDER", "demo")).lower()
    try:
        provider = Provider(raw_provider)
    except ValueError:
        provider = Provider.DEMO

    model_env_map = {
        Provider.OLLAMA: "OLLAMA_MODEL",
        Provider.GROQ: "GROQ_MODEL",
        Provider.GEMINI: "GEMINI_MODEL",
        Provider.OPENROUTER: "OPENROUTER_MODEL",
    }
    env_model_key = model_env_map.get(provider, "")
    model = (
        (model_override or "").strip()
        or (_read_secret(env_model_key) if env_model_key else "")
        or DEFAULT_MODELS[provider]
    )

    key_env_map = {
        Provider.GROQ: "GROQ_API_KEY",
        Provider.GEMINI: "GOOGLE_API_KEY",
        Provider.OPENROUTER: "OPENROUTER_API_KEY",
    }
    env_api_key = key_env_map.get(provider, "")
    api_key = (api_key_override or "").strip() or (
        _read_secret(env_api_key) if env_api_key else ""
    )

    return RuntimeConfig(
        provider=provider,
        model=model,
        temperature=0.2,
        ollama_base_url=_read_secret("OLLAMA_BASE_URL", "http://localhost:11434"),
        api_key=api_key,
        audit_db_path=_read_secret("AUDIT_DB_PATH", "data/audit.db"),
    )


def detect_default_provider() -> Provider:
    """Pick the best available default provider for the current environment."""
    configured = _read_secret("LLM_PROVIDER", "").lower()
    if configured:
        try:
            return Provider(configured)
        except ValueError:
            pass
    if _read_secret("GROQ_API_KEY"):
        return Provider.GROQ
    if _read_secret("GOOGLE_API_KEY"):
        return Provider.GEMINI
    if _read_secret("OPENROUTER_API_KEY"):
        return Provider.OPENROUTER
    return Provider.DEMO
