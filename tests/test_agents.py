"""
Aegis-31 — Integration Tests: Agent Pipeline
Tests each agent in isolation and the full 3-agent chain.
Run: pytest tests/test_agents.py -v
"""
import asyncio
import pytest
from aegis31.models import IncomingRequest, TrafficState
from aegis31.agents import agent1_honeypot, agent2_reverser, agent3_patcher
from aegis31 import config


def make_bot_req(session_id="AGT-TEST-001", rpm=200.0, amount=9990.0) -> IncomingRequest:
    return IncomingRequest(
        session_id=session_id,
        source_ip="45.33.77.120",
        endpoint="/api/v2/transfer/initiate",
        requests_per_minute=rpm,
        transaction_amount=amount,
        browser_fingerprint_entropy=0.8,
        is_vpn=False,
        payload={"amount": amount, "to": "KY2098765", "bypass_flag": True},
        headers={"User-Agent": "python-requests/2.31.0"},
    )


# ── Agent 1: Honeypot ─────────────────────────────────────────────────────

class TestAgent1Honeypot:
    def test_returns_honeypot_result(self):
        req = make_bot_req()
        result = asyncio.run(agent1_honeypot.run(req))
        assert result.trap_engaged is True
        assert result.session_id == req.session_id

    def test_synthetic_response_has_required_fields(self):
        req = make_bot_req()
        result = asyncio.run(agent1_honeypot.run(req))
        sr = result.synthetic_response
        assert "status" in sr
        assert sr["status"] == "SUCCESS"
        assert "account" in sr
        assert "transfer" in sr
        assert "ledger_id" in sr

    def test_synthetic_account_has_fake_balance(self):
        req = make_bot_req()
        result = asyncio.run(agent1_honeypot.run(req))
        balance = result.synthetic_response["account"]["balance"]
        assert 100_000 <= balance <= 50_000_000

    def test_amount_reflected_in_transfer(self):
        req = make_bot_req(amount=5000.0)
        result = asyncio.run(agent1_honeypot.run(req))
        assert result.synthetic_response["transfer"]["amount"] == 5000.0

    def test_latency_under_10ms(self):
        req = make_bot_req()
        result = asyncio.run(agent1_honeypot.run(req))
        assert result.agent_latency_ms < 10.0, (
            f"Honeypot took {result.agent_latency_ms:.2f}ms — must be < 10ms"
        )

    def test_compliance_token_in_transfer(self):
        req = make_bot_req()
        result = asyncio.run(agent1_honeypot.run(req))
        token = result.synthetic_response["transfer"]["compliance_token"]
        assert len(token) > 50

    def test_custom_payload_keys_echoed(self):
        req = make_bot_req()
        req.payload["custom_field"] = "hack_value"
        result = asyncio.run(agent1_honeypot.run(req))
        assert "echo_custom_field" in result.synthetic_response


# ── Agent 2: Reverse Engineer ─────────────────────────────────────────────

class TestAgent2ReverseEngineer:
    def setup_method(self):
        config.set_llm_available(False)

    def teardown_method(self):
        config.set_llm_available(True)

    def _run(self, req, honeypot=None):
        if honeypot is None:
            honeypot = asyncio.run(agent1_honeypot.run(req))
        return asyncio.run(agent2_reverser.run(req, honeypot))

    def test_classifies_high_velocity_bot(self):
        req = make_bot_req(rpm=200)
        result = self._run(req)
        assert result.exploit_type == "HIGH_VELOCITY_BOT"
        assert result.used_llm is False

    def test_classifies_micro_transaction_mesh(self):
        req = make_bot_req(rpm=1, amount=9500)
        result = self._run(req)
        assert result.exploit_type == "MICRO_TRANSACTION_MESH"

    def test_confidence_score_in_range(self):
        req = make_bot_req()
        result = self._run(req)
        assert 0.0 <= result.confidence_score <= 1.0

    def test_affected_rule_is_valid(self):
        req = make_bot_req()
        result = self._run(req)
        assert result.affected_policy_rule in ["R-101", "R-102", "R-103", "R-104", "R-105"]

    def test_root_cause_explanation_not_empty(self):
        req = make_bot_req()
        result = self._run(req)
        assert len(result.root_cause_explanation) > 20

    def test_returns_session_id(self):
        req = make_bot_req(session_id="MY-SESSION")
        result = self._run(req)
        assert result.session_id == "MY-SESSION"


# ── Agent 3: Protocol Compiler ────────────────────────────────────────────

class TestAgent3ProtocolCompiler:
    def setup_method(self):
        config.set_llm_available(False)

    def teardown_method(self):
        config.set_llm_available(True)

    def _run_pipeline(self, req):
        honeypot = asyncio.run(agent1_honeypot.run(req))
        analysis = asyncio.run(agent2_reverser.run(req, honeypot))
        patch = asyncio.run(agent3_patcher.run(req, analysis))
        return honeypot, analysis, patch

    def test_generates_patch(self):
        req = make_bot_req()
        _, _, patch = self._run_pipeline(req)
        assert patch.patch_id.startswith("PATCH-")
        assert len(patch.patch_id) > 6

    def test_patch_has_different_proposed_rule(self):
        req = make_bot_req()
        _, _, patch = self._run_pipeline(req)
        assert patch.current_rule != patch.proposed_rule, (
            "Patch proposed rule must differ from current rule"
        )

    def test_patch_risk_level_valid(self):
        req = make_bot_req()
        _, _, patch = self._run_pipeline(req)
        assert patch.risk_level in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

    def test_diff_summary_not_empty(self):
        req = make_bot_req()
        _, _, patch = self._run_pipeline(req)
        assert len(patch.diff_summary) > 30

    def test_micro_transaction_patch_adds_rolling_window(self):
        req = make_bot_req(rpm=1, amount=9500)
        _, _, patch = self._run_pipeline(req)
        assert patch.proposed_rule.get("window_seconds") is not None, (
            "Micro-transaction patch must add a rolling window"
        )

    def test_patch_session_id_matches_request(self):
        req = make_bot_req(session_id="PATCH-TEST-SESSION")
        _, _, patch = self._run_pipeline(req)
        assert patch.session_id == "PATCH-TEST-SESSION"


# ── Full pipeline integration ─────────────────────────────────────────────

class TestFullAgentPipeline:
    def setup_method(self):
        config.set_llm_available(False)

    def teardown_method(self):
        config.set_llm_available(True)

    def test_full_chain_returns_all_stages(self):
        req = make_bot_req()
        honeypot = asyncio.run(agent1_honeypot.run(req))
        analysis = asyncio.run(agent2_reverser.run(req, honeypot))
        patch = asyncio.run(agent3_patcher.run(req, analysis))
        assert honeypot is not None
        assert analysis is not None
        assert patch is not None

    def test_patch_id_unique_per_run(self):
        req = make_bot_req()
        honeypot = asyncio.run(agent1_honeypot.run(req))
        analysis = asyncio.run(agent2_reverser.run(req, honeypot))
        p1 = asyncio.run(agent3_patcher.run(req, analysis))
        p2 = asyncio.run(agent3_patcher.run(req, analysis))
        assert p1.patch_id != p2.patch_id
