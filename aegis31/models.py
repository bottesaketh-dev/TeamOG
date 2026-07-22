"""
Aegis-31 — Pydantic Models
Shared data structures for the entire application.
"""
from __future__ import annotations
from pydantic import BaseModel, Field
from typing import Literal, Optional, List, Dict, Any
from enum import Enum
import time


class TrafficState(str, Enum):
    CLEAR = "CLEAR"
    UNSURE = "UNSURE"
    BLATANT = "BLATANT"
    FALLBACK = "FALLBACK"   # LLM-down circuit breaker path


class IncomingRequest(BaseModel):
    """Represents a single API request arriving at the AEGIS-31 gateway."""
    session_id: str
    source_ip: str
    endpoint: str
    method: str = "POST"
    payload: Dict[str, Any] = Field(default_factory=dict)
    headers: Dict[str, str] = Field(default_factory=dict)
    # Behavioural signals (populated by client SDK or inferred)
    typing_cadence_ms: Optional[float] = None   # None = API call, no typing
    requests_per_minute: float = 1.0
    transaction_amount: float = 0.0
    is_vpn: bool = False
    browser_fingerprint_entropy: float = 3.5   # bits; low = bot
    # For demo: ground truth (never sent by real clients, only test harness)
    _is_bot: bool = False


class RouterResult(BaseModel):
    session_id: str
    threat_score: float
    state: TrafficState
    score_breakdown: Dict[str, float] = Field(default_factory=dict)
    routing_latency_ms: float = 0.0
    timestamp: float = Field(default_factory=time.time)


class HoneypotResult(BaseModel):
    session_id: str
    synthetic_response: Dict[str, Any]
    trap_engaged: bool = True
    ledger_id: str = ""
    agent_latency_ms: float = 0.0


class ReverseEngineerResult(BaseModel):
    session_id: str
    exploit_type: str
    target_vulnerability: str
    attacker_goal: str
    attack_pattern: str
    confidence_score: float           # 0–1
    affected_policy_rule: str         # e.g. "R-101"
    root_cause_explanation: str
    agent_latency_ms: float = 0.0
    used_llm: bool = False


class PolicyPatch(BaseModel):
    patch_id: str
    session_id: str
    current_rule: Dict[str, Any]
    proposed_rule: Dict[str, Any]
    diff_summary: str
    root_cause: str
    risk_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    agent_latency_ms: float = 0.0


class HITLEmail(BaseModel):
    patch_id: str
    to_name: str
    to_email: str
    subject: str
    body_html: str
    body_plain: str
    file_path: Optional[str] = None
    status: Literal["PENDING", "APPROVED", "REJECTED"] = "PENDING"
    review_notes: str = ""


class PipelineResult(BaseModel):
    """Full end-to-end result for one incoming request."""
    request: IncomingRequest
    router: RouterResult
    honeypot: Optional[HoneypotResult] = None
    reverse_engineer: Optional[ReverseEngineerResult] = None
    policy_patch: Optional[PolicyPatch] = None
    hitl_email: Optional[HITLEmail] = None
    total_latency_ms: float = 0.0
    capital_protected: float = 0.0
    circuit_breaker_active: bool = False
    summary: str = ""


class ApprovalAction(BaseModel):
    patch_id: str
    approved: bool
    reviewer_notes: str = ""


class LogEntry(BaseModel):
    """Single log line for the WebSocket live feed."""
    timestamp: float = Field(default_factory=time.time)
    source: Literal["ATTACKER", "DEFENDER", "SYSTEM", "HITL"]
    level: Literal["INFO", "WARN", "ALERT", "SUCCESS", "ERROR"] = "INFO"
    message: str
    data: Optional[Dict[str, Any]] = None
