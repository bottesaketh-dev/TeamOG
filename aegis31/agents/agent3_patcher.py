"""
Agent 3 — Dynamic Protocol Compiler
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Takes Agent 2's exploit analysis and the current policy state, then
generates a machine-readable JSON policy patch that closes the gap.

This patch is NEVER auto-applied. It is queued for Human-in-the-Loop
review where a named compliance officer must Approve or Reject it.

Primary path  → OpenAI GPT-4o-mini (structured patch generation)
Fallback path → Deterministic patch templates keyed by exploit type
"""
from __future__ import annotations

import asyncio
import json
import time
import uuid
from typing import Any, Dict

from aegis31.models import IncomingRequest, ReverseEngineerResult, PolicyPatch
from aegis31 import config
from aegis31.policy import CURRENT_POLICY, get_current_rule

# ─── LLM client ──────────────────────────────────────────────────────────────
_openai_client = None


def _get_client():
    global _openai_client
    if _openai_client is None:
        from openai import AsyncOpenAI
        _openai_client = AsyncOpenAI(api_key=config.OPENAI_API_KEY)
    return _openai_client


_SYSTEM_PROMPT = """You are the Aegis-31 Policy Compiler for a BFSI GCC in 2031.
Your job is to generate a precise JSON policy patch to close the vulnerability identified by the reverse-engineer agent.

Given the current policy rule and the exploit analysis, return a single valid JSON object with EXACTLY these keys:
{
  "id": "same rule ID as affected_policy_rule",
  "patch_description": "one-sentence summary of what this patch changes",
  "changes": {
    "<field_name>": <new_value>,
    ...
  },
  "diff_summary": "Before/After description of the key change (2-3 sentences)",
  "risk_level": "LOW | MEDIUM | HIGH | CRITICAL",
  "deployment_notes": "any warnings or prerequisites for applying this patch"
}

Be precise and conservative — patches should close the gap without over-blocking legitimate traffic.
Return ONLY the JSON object, no other text."""

_USER_PROMPT_TEMPLATE = """EXPLOIT ANALYSIS:
  Type: {exploit_type}
  Affected Rule: {rule_id}
  Root Cause: {root_cause}
  Attacker Goal: {attacker_goal}
  Confidence: {confidence}

CURRENT RULE ({rule_id}):
{current_rule_json}

Generate a targeted patch for rule {rule_id} that closes this vulnerability."""


async def run(
    req: IncomingRequest,
    analysis: ReverseEngineerResult,
) -> PolicyPatch:
    """Generate a policy patch. Uses LLM if available."""
    t0 = time.perf_counter()
    patch_id = f"PATCH-{uuid.uuid4().hex[:8].upper()}"

    current_rule = get_current_rule(analysis.affected_policy_rule)

    if config.is_llm_available():
        try:
            patch_data = await asyncio.wait_for(
                _llm_generate_patch(analysis, current_rule),
                timeout=config.LLM_TIMEOUT_SECONDS,
            )
        except (asyncio.TimeoutError, Exception):
            patch_data = _deterministic_patch(analysis, current_rule)
    else:
        patch_data = _deterministic_patch(analysis, current_rule)

    proposed = {**current_rule, **patch_data.get("changes", {})}

    latency_ms = round((time.perf_counter() - t0) * 1000, 3)

    return PolicyPatch(
        patch_id=patch_id,
        session_id=req.session_id,
        current_rule=current_rule,
        proposed_rule=proposed,
        diff_summary=patch_data.get("diff_summary", "Policy tightened."),
        root_cause=analysis.root_cause_explanation,
        risk_level=patch_data.get("risk_level", "HIGH"),
        agent_latency_ms=latency_ms,
    )


async def _llm_generate_patch(
    analysis: ReverseEngineerResult,
    current_rule: Dict[str, Any],
) -> Dict[str, Any]:
    client = _get_client()

    user_msg = _USER_PROMPT_TEMPLATE.format(
        exploit_type=analysis.exploit_type,
        rule_id=analysis.affected_policy_rule,
        root_cause=analysis.root_cause_explanation,
        attacker_goal=analysis.attacker_goal,
        confidence=analysis.confidence_score,
        current_rule_json=json.dumps(current_rule, indent=2),
    )

    response = await client.chat.completions.create(
        model=config.OPENAI_MODEL,
        messages=[
            {"role": "system", "content": _SYSTEM_PROMPT},
            {"role": "user", "content": user_msg},
        ],
        temperature=0.1,
        max_tokens=500,
        response_format={"type": "json_object"},
    )

    return json.loads(response.choices[0].message.content)


def _deterministic_patch(
    analysis: ReverseEngineerResult,
    current_rule: Dict[str, Any],
) -> Dict[str, Any]:
    """Pre-defined patch templates keyed by exploit type."""

    PATCHES: Dict[str, Dict[str, Any]] = {
        "HIGH_VELOCITY_BOT": {
            "changes": {"max_rpm": 30, "window_seconds": 60},
            "diff_summary": (
                "BEFORE: Block IPs exceeding 120 rpm. "
                "AFTER: Block IPs exceeding 30 rpm with adaptive backoff. "
                "Rationale: Reduces the attacker's throughput by 75% while keeping legitimate bulk API users under the new cap."
            ),
            "risk_level": "HIGH",
            "deployment_notes": "Coordinate with API product team — some partner integrations run at 40–50 rpm during batch windows.",
        },
        "MICRO_TRANSACTION_MESH": {
            "changes": {
                "window_seconds": 600,
                "aggregate_limit_usd": 25000,
                "applies_to": "rolling_window_aggregate",
            },
            "diff_summary": (
                "BEFORE: Cap applied per individual transaction (no time window). "
                "AFTER: Aggregate cap of $25,000 per 10-minute rolling window per session. "
                "Rationale: Forces MFA on the 3rd consecutive near-cap transaction, blocking the structuring pattern."
            ),
            "risk_level": "CRITICAL",
            "deployment_notes": "Rolling window logic requires a Redis session store update. Estimated 2-hour deployment window.",
        },
        "CROSS_BORDER_ARBITRAGE": {
            "changes": {
                "max_foreign_accounts": 2,
                "window_hours": 6,
                "cross_session_tracking": True,
            },
            "diff_summary": (
                "BEFORE: Track at most 3 foreign accounts per session in 24h. "
                "AFTER: Track max 2 foreign accounts across all sessions from the same authenticated user in 6h. "
                "Rationale: Cross-session tracking closes the multi-session bypass."
            ),
            "risk_level": "HIGH",
            "deployment_notes": "Requires user-level (not session-level) aggregation in the fraud DB. Schema migration needed.",
        },
        "ENDPOINT_MORPHING": {
            "changes": {"schema_diff_threshold": 0.3, "action": "block_and_flag"},
            "diff_summary": (
                "BEFORE: Log-only when schema drift > 80%. "
                "AFTER: Block and flag when schema drift > 30% across consecutive calls. "
                "Rationale: 30% threshold catches the incremental mutation pattern (avg 25% change per request) before full payload replacement."
            ),
            "risk_level": "MEDIUM",
            "deployment_notes": "New versioned schema registry required to compute diff accurately.",
        },
        "API_SCHEMA_INJECTION": {
            "changes": {"schema_diff_threshold": 0.2, "action": "quarantine"},
            "diff_summary": (
                "BEFORE: Log-only at 80% schema drift. "
                "AFTER: Quarantine session at 20% unexpected schema drift. "
                "Rationale: Zero tolerance for field injection — any unexpected schema change should halt the session."
            ),
            "risk_level": "CRITICAL",
            "deployment_notes": "Strict schema pinning may break legitimate API upgrades. Require version header for all clients.",
        },
        "UNKNOWN": {
            "changes": {"max_rpm": 10, "window_seconds": 60},
            "diff_summary": (
                "BEFORE: Standard rate limit of 120 rpm. "
                "AFTER: Conservative limit of 10 rpm pending manual investigation. "
                "Rationale: Unknown attack pattern — conservative limit applied until human analyst completes investigation."
            ),
            "risk_level": "MEDIUM",
            "deployment_notes": "Temporary patch only. Schedule threat intelligence review within 24h.",
        },
    }

    template = PATCHES.get(analysis.exploit_type, PATCHES["UNKNOWN"])
    return template
