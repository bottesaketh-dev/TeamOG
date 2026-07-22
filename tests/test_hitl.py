"""
Aegis-31 — Tests: HITL Email & Approval Flow
Tests email generation, .eml file saving, approval, rejection, and policy update.
Run: pytest tests/test_hitl.py -v
"""
import asyncio
import os
import tempfile
from pathlib import Path

import pytest

from aegis31.models import IncomingRequest
from aegis31.agents import agent1_honeypot, agent2_reverser, agent3_patcher
from aegis31.hitl import email_service, approval_store
from aegis31 import config, policy as policy_module


def make_bot_req() -> IncomingRequest:
    return IncomingRequest(
        session_id="HITL-TEST-001",
        source_ip="45.33.77.120",
        endpoint="/api/v2/transfer/initiate",
        requests_per_minute=200.0,
        transaction_amount=9990.0,
        browser_fingerprint_entropy=0.8,
        is_vpn=False,
        payload={"amount": 9990, "to": "KY2098765"},
        headers={},
    )


def _run_pipeline_sync(tmp_dir: str):
    """Build a full patch+analysis in-process (synchronous wrapper)."""
    config.set_llm_available(False)
    config.HITL_EMAIL_DIR = tmp_dir
    config.HITL_EMAIL_OUTPUT = "file"
    req = make_bot_req()
    honeypot = asyncio.run(agent1_honeypot.run(req))
    analysis = asyncio.run(agent2_reverser.run(req, honeypot))
    patch = asyncio.run(agent3_patcher.run(req, analysis))
    hitl = asyncio.run(email_service.draft_and_save(patch, analysis))
    return req, patch, analysis, hitl


@pytest.fixture(autouse=True)
def reset_state(tmp_path):
    """Reset approval store and use temp email dir."""
    approval_store.clear()
    yield str(tmp_path)
    config.set_llm_available(True)
    approval_store.clear()


class TestEmailGeneration:
    def test_draft_and_save_returns_hitl_email(self, reset_state):
        _, patch, _, hitl = _run_pipeline_sync(reset_state)
        assert hitl.patch_id == patch.patch_id
        assert hitl.status == "PENDING"

    def test_eml_file_is_created(self, reset_state):
        _, _, _, hitl = _run_pipeline_sync(reset_state)
        assert hitl.file_path is not None
        assert Path(hitl.file_path).exists(), f"EML file not found: {hitl.file_path}"

    def test_eml_file_is_valid_mime(self, reset_state):
        import email as email_lib
        _, _, _, hitl = _run_pipeline_sync(reset_state)
        with open(hitl.file_path, "r", encoding="utf-8") as f:
            raw = f.read()
        msg = email_lib.message_from_string(raw)
        assert msg["Subject"] is not None
        assert "AEGIS-31" in msg["Subject"]

    def test_email_contains_patch_id(self, reset_state):
        _, patch, _, hitl = _run_pipeline_sync(reset_state)
        assert patch.patch_id in hitl.body_plain
        assert patch.patch_id in hitl.body_html

    def test_email_contains_root_cause(self, reset_state):
        _, _, analysis, hitl = _run_pipeline_sync(reset_state)
        # First 30 chars of root cause should appear in the plain-text email
        assert analysis.root_cause_explanation[:30] in hitl.body_plain

    def test_email_contains_approve_url(self, reset_state):
        _, patch, _, hitl = _run_pipeline_sync(reset_state)
        assert f"/api/approve/{patch.patch_id}" in hitl.body_html

    def test_email_contains_reject_url(self, reset_state):
        _, patch, _, hitl = _run_pipeline_sync(reset_state)
        assert f"/api/reject/{patch.patch_id}" in hitl.body_html

    def test_email_subject_contains_risk_level(self, reset_state):
        _, patch, _, hitl = _run_pipeline_sync(reset_state)
        assert patch.risk_level in hitl.subject

    def test_to_email_correct(self, reset_state):
        _, _, _, hitl = _run_pipeline_sync(reset_state)
        assert hitl.to_email == config.HITL_COMPLIANCE_EMAIL


class TestApprovalStore:
    def test_enqueue_adds_to_queue(self, reset_state):
        _, patch, analysis, hitl = _run_pipeline_sync(reset_state)
        approval_store.enqueue(hitl, patch, analysis)
        pending = approval_store.list_pending()
        assert any(p["patch_id"] == patch.patch_id for p in pending)

    def test_approve_changes_status(self, reset_state):
        _, patch, analysis, hitl = _run_pipeline_sync(reset_state)
        approval_store.enqueue(hitl, patch, analysis)
        result = approval_store.approve(patch.patch_id, "Approved by test")
        assert result is True
        entry = approval_store.get(patch.patch_id)
        assert entry[0].status == "APPROVED"

    def test_reject_changes_status(self, reset_state):
        _, patch, analysis, hitl = _run_pipeline_sync(reset_state)
        approval_store.enqueue(hitl, patch, analysis)
        result = approval_store.reject(patch.patch_id, "Too aggressive")
        assert result is True
        entry = approval_store.get(patch.patch_id)
        assert entry[0].status == "REJECTED"

    def test_approve_unknown_patch_returns_false(self, reset_state):
        assert approval_store.approve("NONEXISTENT-PATCH") is False

    def test_reject_unknown_patch_returns_false(self, reset_state):
        assert approval_store.reject("NONEXISTENT-PATCH") is False

    def test_approve_updates_live_policy(self, reset_state):
        """Approving a patch should mutate the in-memory policy version."""
        _, patch, analysis, hitl = _run_pipeline_sync(reset_state)
        approval_store.enqueue(hitl, patch, analysis)
        old_version = policy_module.CURRENT_POLICY["version"]
        approval_store.approve(patch.patch_id)
        new_version = policy_module.CURRENT_POLICY["version"]
        assert new_version != old_version, (
            "Policy version should increment after patch approval"
        )

    def test_reject_does_not_update_policy(self, reset_state):
        _, patch, analysis, hitl = _run_pipeline_sync(reset_state)
        approval_store.enqueue(hitl, patch, analysis)
        old_version = policy_module.CURRENT_POLICY["version"]
        approval_store.reject(patch.patch_id)
        new_version = policy_module.CURRENT_POLICY["version"]
        assert old_version == new_version, (
            "Policy version must NOT change when patch is rejected"
        )
