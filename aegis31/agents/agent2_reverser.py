"""
Agent 2 — Adversarial Reverse-Engineer
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Analyses the attacker's full API payload + session history using an LLM
to determine what exploit they are attempting, which vulnerability they
are targeting, and which existing policy rule allowed them to get this far.

Primary path  → OpenAI GPT-4o-mini (structured JSON output)
Fallback path → Deterministic rule-table (when LLM is unavailable/timeout)
"""
from __future__ import annotations

import asyncio
import json
import time
from typing import Any, Dict

from aegis31.models import IncomingRequest, HoneypotResult, ReverseEngineerResult
from aegis31 import config
from aegis31.policy import ATTACK_TO_RULE_MAP, CURRENT_POLICY, get_current_rule

# ─── LLM client (lazy import so app starts without key) ─────────────────────
_openai_client = None


def _get_client():
    global _openai_client
    if _openai_client is None:
        from openai import AsyncOpenAI
        _openai_client = AsyncOpenAI(api_key=config.OPENAI_API_KEY)
    return _openai_client


# ─── System prompt ───────────────────────────────────────────────────────────
_SYSTEM_PROMPT = """You are the Aegis-31 Adversarial Intelligence Engine operating in 2031.
Your job is to analyse API attack payloads intercepted by our banking honeypot and reverse-engineer the attacker's intent.

Given an intercepted request payload and session context, you MUST return a single valid JSON object with EXACTLY these keys:
{
  "exploit_type": "string — one of: HIGH_VELOCITY_BOT | MICRO_TRANSACTION_MESH | CROSS_BORDER_ARBITRAGE | ENDPOINT_MORPHING | SESSION_HIJACK | CREDENTIAL_STUFFING | API_SCHEMA_INJECTION | UNKNOWN",
  "target_vulnerability": "string — which system flaw they are targeting (1-2 sentences)",
  "attacker_goal": "string — what the attacker is trying to achieve (1-2 sentences)",
  "attack_pattern": "string — technical description of the attack pattern (1-2 sentences)",
  "confidence_score": float between 0.0 and 1.0,
  "affected_policy_rule": "string — rule ID from: R-101 | R-102 | R-103 | R-104 | R-105",
  "root_cause_explanation": "string — why the existing policy rule failed to catch this (2-3 sentences, technical)"
}

Be precise, technical, and concise. Do NOT add any text outside the JSON object."""

_USER_PROMPT_TEMPLATE = """INTERCEPTED REQUEST ANALYSIS:

Session ID: {session_id}
Source IP: {source_ip}
Endpoint: {endpoint}
Requests/min: {rpm}
Transaction Amount: ${amount}
VPN Active: {vpn}
Browser Fingerprint Entropy: {entropy} bits
Typing Cadence: {typing}

Raw Payload:
{payload}

Session History (last 5 events):
{history}

Current Policy Rules (JSON):
{policy_rules}

Analyse the above and return the JSON object."""


async def run(
    req: IncomingRequest,
    honeypot: HoneypotResult,
    session_history: list[Dict[str, Any]] | None = None,
) -> ReverseEngineerResult:
    """Reverse-engineer the attacker's intent. Uses LLM if available."""
    t0 = time.perf_counter()

    if config.is_llm_available():
        try:
            result = await asyncio.wait_for(
                _llm_analyse(req, honeypot, session_history or []),
                timeout=config.LLM_TIMEOUT_SECONDS,
            )
            result.agent_latency_ms = round((time.perf_counter() - t0) * 1000, 3)
            result.used_llm = True
            return result
        except (asyncio.TimeoutError, Exception):
            pass  # fall through to deterministic fallback

    # ─── Deterministic fallback ───────────────────────────────────────────────
    result = _deterministic_analyse(req)
    result.agent_latency_ms = round((time.perf_counter() - t0) * 1000, 3)
    result.used_llm = False
    return result


async def _llm_analyse(
    req: IncomingRequest,
    honeypot: HoneypotResult,
    session_history: list,
) -> ReverseEngineerResult:
    client = _get_client()

    history_str = "\n".join(
        f"  [{i+1}] {h}" for i, h in enumerate(session_history[-5:])
    ) or "  (no prior history)"

    typing_str = (
        f"{req.typing_cadence_ms:.0f}ms avg inter-keystroke"
        if req.typing_cadence_ms
        else "N/A (no browser typing detected — API call)"
    )

    user_msg = _USER_PROMPT_TEMPLATE.format(
        session_id=req.session_id,
        source_ip=req.source_ip,
        endpoint=req.endpoint,
        rpm=req.requests_per_minute,
        amount=req.transaction_amount,
        vpn=req.is_vpn,
        entropy=req.browser_fingerprint_entropy,
        typing=typing_str,
        payload=json.dumps(req.payload, indent=2)[:800],
        history=history_str,
        policy_rules=json.dumps(
            {k: v for k, v in CURRENT_POLICY["rules"].items()}, indent=2
        )[:600],
    )

    response = await client.chat.completions.create(
        model=config.OPENAI_MODEL,
        messages=[
            {"role": "system", "content": _SYSTEM_PROMPT},
            {"role": "user", "content": user_msg},
        ],
        temperature=0.1,
        max_tokens=600,
        response_format={"type": "json_object"},
    )

    raw = json.loads(response.choices[0].message.content)
    return ReverseEngineerResult(
        session_id=req.session_id,
        exploit_type=raw.get("exploit_type", "UNKNOWN"),
        target_vulnerability=raw.get("target_vulnerability", "Unknown"),
        attacker_goal=raw.get("attacker_goal", "Unknown"),
        attack_pattern=raw.get("attack_pattern", "Unknown"),
        confidence_score=float(raw.get("confidence_score", 0.5)),
        affected_policy_rule=raw.get("affected_policy_rule", "R-102"),
        root_cause_explanation=raw.get("root_cause_explanation", ""),
    )


def _deterministic_analyse(req: IncomingRequest) -> ReverseEngineerResult:
    """Rule-based fallback when LLM is unavailable."""

    # Classify by request features
    if req.requests_per_minute > 60:
        exploit_type = "HIGH_VELOCITY_BOT"
        confidence = min(0.7 + (req.requests_per_minute - 60) / 200, 0.98)
    elif 9000 <= req.transaction_amount < 10000:
        exploit_type = "MICRO_TRANSACTION_MESH"
        confidence = 0.85
    elif req.is_vpn and req.requests_per_minute < 5:
        exploit_type = "CROSS_BORDER_ARBITRAGE"
        confidence = 0.72
    elif len(str(req.payload)) > 2000:
        exploit_type = "API_SCHEMA_INJECTION"
        confidence = 0.78
    else:
        exploit_type = "UNKNOWN"
        confidence = 0.60

    rule_id = ATTACK_TO_RULE_MAP.get(exploit_type, "R-102")
    rule = get_current_rule(rule_id)

    DESCRIPTIONS = {
        "HIGH_VELOCITY_BOT": {
            "vuln": "Rate limiter threshold too high (R-102: 120 rpm). Bot sends 150+ rpm staying just under catastrophic limits.",
            "goal": "Flood the payment API to extract settlement timing windows for front-running attacks.",
            "pattern": "Uniform inter-request timing (~400ms) with recycled browser fingerprints and residential IP rotation.",
            "root_cause": f"Rule {rule_id} only blocks at {rule.get('max_rpm', 120)} rpm. The attacker operates at ~{int(req.requests_per_minute)} rpm, staying under the hard block while gathering API intelligence at machine speed.",
        },
        "MICRO_TRANSACTION_MESH": {
            "vuln": "Per-transaction cap (R-101) lacks rolling-window aggregation. Each $9,990 transfer looks individually benign.",
            "goal": "Move large sums offshore by structuring transactions just under the $10,000 MFA and CTR reporting threshold.",
            "pattern": "Repeated $9,990-$9,999 transfers to newly-created offshore entities at 1-transaction-per-minute cadence.",
            "root_cause": (
                f"Rule {rule_id} evaluates each transaction in isolation with no aggregate window. "
                f"The attacker's total exposure is ${req.transaction_amount * 10:,.0f}+ "
                "but no single event crosses the threshold."
            ),
        },
        "CROSS_BORDER_ARBITRAGE": {
            "vuln": "R-104 caps at 3 foreign accounts in 24h. Attacker uses separate sessions to distribute transfers.",
            "goal": "Exploit regulatory gaps between jurisdictions by rapidly moving funds through shell accounts before reporting windows close.",
            "pattern": "Low-frequency VPN-masked transfers to jurisdictions with T+2 settlement, each session under the foreign-account cap.",
            "root_cause": f"Rule {rule_id} tracks per-session foreign account counts. The attacker uses {int(req.requests_per_minute)} sessions to stay at or below {rule.get('max_foreign_accounts', 3)} per session, evading the aggregate.",
        },
        "API_SCHEMA_INJECTION": {
            "vuln": "R-103 schema diff threshold too lenient (0.8). Attacker morphs payload schema each request.",
            "goal": "Inject malicious fields into the transaction schema to override compliance flags or inject audit-trail manipulation.",
            "pattern": "Progressive payload mutation — each request adds or renames 1-2 fields, staying under the schema change threshold.",
            "root_cause": f"Rule {rule_id} allows up to {rule.get('schema_diff_threshold', 0.8)*100:.0f}% schema drift. Attacker's incremental mutations cumulatively replace the entire payload schema across 5-10 requests.",
        },
        "UNKNOWN": {
            "vuln": "Anomalous traffic pattern not matching known signatures. Possible novel attack vector.",
            "goal": "Intent unclear — potentially reconnaissance or multi-stage attack initialization.",
            "pattern": "Irregular request timing and payload structure inconsistent with normal API usage patterns.",
            "root_cause": "No single existing rule covers this pattern. The attack may be exploiting gaps between multiple rules rather than a single threshold.",
        },
    }

    desc = DESCRIPTIONS.get(exploit_type, DESCRIPTIONS["UNKNOWN"])

    return ReverseEngineerResult(
        session_id=req.session_id,
        exploit_type=exploit_type,
        target_vulnerability=desc["vuln"],
        attacker_goal=desc["goal"],
        attack_pattern=desc["pattern"],
        confidence_score=round(confidence, 4),
        affected_policy_rule=rule_id,
        root_cause_explanation=desc["root_cause"],
    )
