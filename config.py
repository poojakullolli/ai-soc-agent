"""
config.py — Centralised configuration loader for the AI SOC Agent.

Loads settings from environment variables (and an optional .env file).
All other modules import from here — no direct os.environ calls elsewhere.
"""

import os
import logging
from pathlib import Path
from dotenv import load_dotenv

# ---------------------------------------------------------------------------
# Load .env file if present (safe to call even when the file is absent)
# ---------------------------------------------------------------------------
_env_path = Path(__file__).parent / ".env"
load_dotenv(dotenv_path=_env_path)

# ---------------------------------------------------------------------------
# OpenAI
# ---------------------------------------------------------------------------
OPENAI_API_KEY: str = os.environ.get("OPENAI_API_KEY", "")
OPENAI_MODEL: str = os.environ.get("OPENAI_MODEL", "gpt-4o")

# ---------------------------------------------------------------------------
# Agent behaviour
# ---------------------------------------------------------------------------
MAX_ITERATIONS: int = int(os.environ.get("MAX_ITERATIONS", "10"))
LLM_TEMPERATURE: float = float(os.environ.get("LLM_TEMPERATURE", "0"))

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
LOG_LEVEL: str = os.environ.get("LOG_LEVEL", "INFO").upper()

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)

logger = logging.getLogger("soc_agent.config")


def validate_config() -> None:
    """Raise a clear error if required configuration is missing."""
    if not OPENAI_API_KEY:
        raise EnvironmentError(
            "OPENAI_API_KEY is not set. "
            "Copy .env.example to .env and add your OpenAI API key."
        )
    logger.info("Configuration loaded — model=%s, max_iterations=%d", OPENAI_MODEL, MAX_ITERATIONS)
