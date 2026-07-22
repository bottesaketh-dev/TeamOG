"""
Aegis-31 — Three-State Traffic Router
Deterministic threat-scoring engine. <5ms latency, zero LLM dependency.

Score components (all 0–1, weighted sum):
  velocity_score     — how fast requests are arriving
  amount_score       — transaction size vs. policy cap
  fingerprint_score  — browser entropy (bots have low entropy)
  vpn_score          — VPN/TOR flag
  payload_score      — structural anomaly in the API payload
  session_score      — cumulative session suspicion
"""
from __future__ import annotations

import time
import math
import hashlib
from collections import defaultdict, deque
from typing import Dict, Deque, Tuple

from aegis31.models import IncomingRequest, RouterResult, TrafficState
from aegis31 import config


# ─── Per-session rolling windows ─────────────────────────────────────────────
# We keep (timestamp, amount) tuples in a deque per session_id
_session_history: Dict[str, Deque[Tuple[float, float]]] = defaultdict(
    lambda: deque(maxlen=500)
)
# Accumulated suspicion score per session (0–1)
_session_suspicion: Dict[str, float] = defaultdict(float)
# Sessions permanently trapped in State 3
_trapped_sessions: set = set()


def get_trapped_sessions() -> set:
    return _trapped_sessions


def trap_session(session_id: str) -> None:
    _trapped_sessions.add(session_id)
    _session_suspicion[session_id] = 1.0


def reset_session(session_id: str) -> None:
    _session_history.pop(session_id, None)
    _session_suspicion.pop(session_id, None)
    _trapped_sessions.discard(session_id)


def route(req: IncomingRequest) -> RouterResult:
    """Score the request and assign it to State 1/2/3."""
    t0 = time.perf_counter()

    # Already permanently trapped
    if req.session_id in _trapped_sessions:
        latency = (time.perf_counter() - t0) * 1000
        return RouterResult(
            session_id=req.session_id,
            threat_score=1.0,
            state=TrafficState.BLATANT,
            score_breakdown={"trapped": 1.0},
            routing_latency_ms=latency,
        )

    # Record this request in session history
    _session_history[req.session_id].append((time.time(), req.transaction_amount))

    breakdown: Dict[str, float] = {}

    # 1. Velocity score
    breakdown["velocity"] = _velocity_score(req)

    # 2. Transaction amount score
    breakdown["amount"] = _amount_score(req)

    # 3. Browser fingerprint entropy (low = bot)
    breakdown["fingerprint"] = _fingerprint_score(req)

    # 4. VPN / TOR flag
    breakdown["vpn"] = 0.25 if req.is_vpn else 0.0

    # 5. Payload structural anomaly
    breakdown["payload"] = _payload_anomaly_score(req)

    # 6. Cumulative session suspicion (previous interactions)
    breakdown["session"] = _session_suspicion.get(req.session_id, 0.0)

    # Weighted sum  (must sum to 1.0)
    # Design intent: velocity + fingerprint alone should push an obvious bot to BLATANT (≥0.75)
    weights = {
        "velocity":    0.40,
        "amount":      0.12,
        "fingerprint": 0.30,
        "vpn":         0.08,
        "payload":     0.05,
        "session":     0.05,
    }
    score = sum(weights[k] * v for k, v in breakdown.items())
    score = min(max(score, 0.0), 1.0)

    # Update cumulative session suspicion (weighted decay + new score)
    prev = _session_suspicion.get(req.session_id, 0.0)
    _session_suspicion[req.session_id] = min(prev * 0.7 + score * 0.3, 1.0)

    # Classify
    if score < config.CLEAR_THRESHOLD:
        state = TrafficState.CLEAR
    elif score < config.BLATANT_THRESHOLD:
        state = TrafficState.UNSURE
    else:
        state = TrafficState.BLATANT
        trap_session(req.session_id)  # permanently trap

    latency = (time.perf_counter() - t0) * 1000
    return RouterResult(
        session_id=req.session_id,
        threat_score=round(score, 4),
        state=state,
        score_breakdown={k: round(v, 4) for k, v in breakdown.items()},
        routing_latency_ms=round(latency, 3),
    )


def check_rolling_window_escalation(session_id: str) -> bool:
    """
    Agent 2 async check: did a CLEAR session accumulate suspicious
    aggregate behaviour over the last 10 minutes?
    Returns True if session should be escalated to State 3.
    """
    history = list(_session_history.get(session_id, []))
    now = time.time()
    window = [amt for ts, amt in history if now - ts <= 600]  # 10-min window

    if len(window) < 5:
        return False

    # Heuristic 1: >= 5 transactions each just under $10k (smurfing)
    near_cap = sum(1 for amt in window if 9000 <= amt <= 9999)
    if near_cap >= 5:
        return True

    # Heuristic 2: >= 10 transactions total in 10 min (micro-flooding)
    if len(window) >= 10:
        return True

    return False


# ─── Score helpers ─────────────────────────────────────────────────────────

def _velocity_score(req: IncomingRequest) -> float:
    """Map requests-per-minute to 0–1 threat score."""
    rpm = req.requests_per_minute
    # < 5 rpm → human-like, score ≈ 0.0
    # 60 rpm → suspicious, score ≈ 0.5
    # 200+ rpm → obvious bot, score ≈ 1.0
    if rpm <= 5:
        return 0.0
    if rpm >= 200:
        return 1.0
    return (rpm - 5) / 195


def _amount_score(req: IncomingRequest) -> float:
    """Higher transactions near the MFA cap are more suspicious."""
    amt = req.transaction_amount
    cap = 10_000
    if amt <= 0:
        return 0.0
    if amt >= cap:
        return 1.0
    # 9000–9999 range is a classic smurfing band
    if 9000 <= amt < cap:
        return 0.8
    return min(amt / cap, 1.0)


def _fingerprint_score(req: IncomingRequest) -> float:
    """
    Low browser fingerprint entropy = likely bot.
    Human browsers typically score 3.5–4.5 bits.
    Bots with spoofed fingerprints score 1.0–2.0.
    """
    entropy = req.browser_fingerprint_entropy
    if entropy >= 3.5:
        return 0.0
    if entropy <= 1.0:
        return 1.0
    return (3.5 - entropy) / 2.5


def _payload_anomaly_score(req: IncomingRequest) -> float:
    """
    Flag structurally anomalous payloads:
    - Very deep nesting
    - Injection-like keys
    - Unusually large payloads
    """
    payload = req.payload
    if not payload:
        return 0.0

    flags = 0
    payload_str = str(payload)

    # Injection patterns
    injection_markers = ["UNION", "SELECT", "DROP", "EXEC", "--", "1=1", "<script"]
    if any(m.lower() in payload_str.lower() for m in injection_markers):
        flags += 2

    # Abnormally large
    if len(payload_str) > 2000:
        flags += 1

    # Deeply nested (> 4 levels approximated by counting braces)
    if payload_str.count("{") > 8:
        flags += 1

    return min(flags / 4, 1.0)
