"""
Aegis-31 — Current Policy State & Root Cause Mapper
Maintains the live policy JSON and explains which rule was breached.
"""
from __future__ import annotations
import copy
from typing import Dict, Any

# ─── Baseline Policy (what the bank has BEFORE any patches) ─────────────────
# Kept as the immutable source-of-truth. Call reset_policy() to restore.
_BASELINE_POLICY: Dict[str, Any] = {
    "version": "2031.07.0",
    "rules": {
        "R-101": {
            "id": "R-101",
            "name": "Per-Transaction Velocity Cap",
            "description": "Block single transactions exceeding $10,000 without MFA",
            "threshold_usd": 10000,
            "window_seconds": None,          # ← GAP: no rolling-window check
            "applies_to": "single_transaction",
            "action": "require_mfa",
        },
        "R-102": {
            "id": "R-102",
            "name": "Request Rate Limiter",
            "description": "Block IPs sending > 120 requests/min",
            "max_rpm": 120,                  # ← GAP: too high for stealth bots
            "window_seconds": 60,
            "action": "block_ip",
        },
        "R-103": {
            "id": "R-103",
            "name": "Endpoint Mutation Guard",
            "description": "Flag payloads with schema changes across consecutive calls",
            "schema_diff_threshold": 0.8,   # ← GAP: threshold too lenient
            "action": "log_only",
        },
        "R-104": {
            "id": "R-104",
            "name": "Cross-Border Transfer Cap",
            "description": "Flag transfers to > 3 unique foreign accounts in 24h",
            "max_foreign_accounts": 3,       # ← GAP: doesn't detect offshore mesh
            "window_hours": 24,
            "action": "flag_for_review",
        },
        "R-105": {
            "id": "R-105",
            "name": "Session Anomaly Detector",
            "description": "Terminate sessions with > 50 API calls/min",
            "max_calls_per_session_min": 50,
            "action": "terminate_session",
        },
    },
    "circuit_breaker": {
        "fallback_rate_limit_rpm": 5,
        "max_unauth_txn_usd": 10000,
        "llm_timeout_ms": 5000,
    },
}

# Live mutable copy — this is what the system actually uses at runtime.
# reset_policy() restores it to _BASELINE_POLICY without restarting the server.
CURRENT_POLICY: Dict[str, Any] = copy.deepcopy(_BASELINE_POLICY)


# ─── Maps each attack scenario → the rule that let it through ───────────────
ATTACK_TO_RULE_MAP: Dict[str, str] = {
    "HIGH_VELOCITY_BOT": "R-102",
    "MICRO_TRANSACTION_MESH": "R-101",
    "CROSS_BORDER_ARBITRAGE": "R-104",
    "ENDPOINT_MORPHING": "R-103",
    "SESSION_HIJACK": "R-105",
    "UNKNOWN": "R-102",
}


def get_current_rule(rule_id: str) -> Dict[str, Any]:
    return CURRENT_POLICY["rules"].get(rule_id, {})


def apply_patch(rule_id: str, proposed_rule: Dict[str, Any]) -> None:
    """
    Mutate the in-memory policy when a HITL patch is approved.

    Args:
        rule_id:       The rule to update (e.g. "R-102").
        proposed_rule: The full merged rule dict (current fields + changes).
    """
    if rule_id and rule_id in CURRENT_POLICY["rules"]:
        CURRENT_POLICY["rules"][rule_id].update(proposed_rule)
        # Bump the micro version so the dashboard can show the change live
        parts = CURRENT_POLICY["version"].split(".")
        micro = int(parts[-1]) + 1
        CURRENT_POLICY["version"] = ".".join(parts[:-1] + [str(micro)])


def reset_policy() -> None:
    """Restore CURRENT_POLICY to the baseline (e.g. on server restart / demo reset)."""
    global CURRENT_POLICY
    CURRENT_POLICY.clear()
    CURRENT_POLICY.update(copy.deepcopy(_BASELINE_POLICY))


def get_policy_snapshot() -> Dict[str, Any]:
    """Return a deep copy of the current policy for display."""
    return copy.deepcopy(CURRENT_POLICY)
