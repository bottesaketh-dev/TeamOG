"""
Aegis-31 — Configuration
Loads from .env file or environment variables.
"""
import os
from dotenv import load_dotenv

load_dotenv()

# ─── LLM ────────────────────────────────────────────────────────────────────
OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")
OPENAI_MODEL: str = os.getenv("OPENAI_MODEL", "gpt-4o-mini")

# ─── Server ─────────────────────────────────────────────────────────────────
HOST: str = os.getenv("HOST", "0.0.0.0")
PORT: int = int(os.getenv("PORT", "8000"))
DEBUG: bool = os.getenv("DEBUG", "true").lower() == "true"

# ─── Email (HITL) ────────────────────────────────────────────────────────────
HITL_EMAIL_OUTPUT: str = os.getenv("HITL_EMAIL_OUTPUT", "file")
HITL_EMAIL_DIR: str = os.getenv("HITL_EMAIL_DIR", "hitl_emails")
HITL_COMPLIANCE_EMAIL: str = os.getenv("HITL_COMPLIANCE_EMAIL", "compliance@bankgcc.com")
HITL_COMPLIANCE_NAME: str = os.getenv("HITL_COMPLIANCE_NAME", "Compliance Officer")

# ─── Routing Thresholds ──────────────────────────────────────────────────────
CLEAR_THRESHOLD: float = float(os.getenv("CLEAR_THRESHOLD", "0.30"))
BLATANT_THRESHOLD: float = float(os.getenv("BLATANT_THRESHOLD", "0.75"))

# ─── Circuit Breaker Fallback ────────────────────────────────────────────────
FALLBACK_RATE_LIMIT: int = int(os.getenv("FALLBACK_RATE_LIMIT", "5"))
FALLBACK_MAX_TXN: float = float(os.getenv("FALLBACK_MAX_TXN", "10000"))
LLM_TIMEOUT_SECONDS: float = float(os.getenv("LLM_TIMEOUT_SECONDS", "5"))

# ─── LLM health ──────────────────────────────────────────────────────────────
_llm_available: bool = True  # runtime flag — toggled by circuit breaker tests

def set_llm_available(v: bool) -> None:
    global _llm_available
    _llm_available = v

def is_llm_available() -> bool:
    return _llm_available and bool(OPENAI_API_KEY)
