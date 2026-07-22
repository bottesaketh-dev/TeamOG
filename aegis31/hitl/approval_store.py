"""
Aegis-31 — HITL Approval Store
In-memory queue of pending, approved, and rejected policy patches.
Thread-safe for single-process FastAPI (asyncio event loop).
"""
from __future__ import annotations

from typing import Dict, Optional
from aegis31.models import HITLEmail, PolicyPatch, ReverseEngineerResult
from aegis31 import policy as policy_module

# patch_id → (HITLEmail, PolicyPatch, ReverseEngineerResult)
_queue: Dict[str, tuple] = {}


def enqueue(email: HITLEmail, patch: PolicyPatch, analysis: ReverseEngineerResult) -> None:
    _queue[email.patch_id] = (email, patch, analysis)


def get(patch_id: str) -> Optional[tuple]:
    return _queue.get(patch_id)


def list_pending() -> list[dict]:
    results = []
    for pid, (em, patch, analysis) in _queue.items():
        results.append({
            "patch_id": pid,
            "status": em.status,
            "subject": em.subject,
            "exploit_type": analysis.exploit_type,
            "risk_level": patch.risk_level,
            "affected_rule": analysis.affected_policy_rule,
            "confidence": analysis.confidence_score,
            "session_id": patch.session_id,
            "file_path": em.file_path,
        })
    return results


def approve(patch_id: str, notes: str = "") -> bool:
    entry = _queue.get(patch_id)
    if not entry:
        return False
    em, patch, analysis = entry
    em.status = "APPROVED"
    em.review_notes = notes
    # Apply the patch to the live policy:
    # rule_id comes from the analysis, proposed_rule is the merged rule from the patch.
    policy_module.apply_patch(
        rule_id=analysis.affected_policy_rule,
        proposed_rule=patch.proposed_rule,
    )
    return True


def reject(patch_id: str, notes: str = "") -> bool:
    entry = _queue.get(patch_id)
    if not entry:
        return False
    em, patch, analysis = entry
    em.status = "REJECTED"
    em.review_notes = notes
    return True


def clear() -> None:
    """For test resets."""
    _queue.clear()
