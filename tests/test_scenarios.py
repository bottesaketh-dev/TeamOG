"""
Aegis-31 — End-to-End Scenario Tests
Tests the full HTTP API pipeline for all 5 demo scenarios.
Run: pytest tests/test_scenarios.py -v
(Requires the server to be running, or uses TestClient in-process)
"""
import pytest
from fastapi.testclient import TestClient
from aegis31.main import app
from aegis31 import config
from aegis31.router import reset_session
from aegis31.hitl import approval_store

client = TestClient(app)


@pytest.fixture(autouse=True)
def reset():
    config.set_llm_available(False)
    approval_store.clear()
    for sess in ["BOT-BLATANT-001", "BOT-STEALTH-001", "HUMAN-VPN-001",
                 "BOT-SHAPE-001", "TEST-FALLBACK-001"]:
        reset_session(sess)
    yield
    config.set_llm_available(True)


class TestStatusEndpoint:
    def test_status_online(self):
        r = client.get("/api/status")
        assert r.status_code == 200
        data = r.json()
        assert data["status"] == "online"

    def test_status_has_policy_version(self):
        r = client.get("/api/status")
        assert "policy_version" in r.json()


class TestPolicyEndpoint:
    def test_policy_has_rules(self):
        r = client.get("/api/policy")
        assert r.status_code == 200
        data = r.json()
        assert "rules" in data
        assert "R-101" in data["rules"]
        assert "R-102" in data["rules"]


class TestScenario1BlatantBot:
    def test_blatant_bot_routes_to_state_3(self):
        r = client.post("/api/run-scenario/blatant_bot")
        assert r.status_code == 200
        data = r.json()
        result = data["results"][0]
        assert result["router"]["state"] == "BLATANT"

    def test_blatant_bot_engages_honeypot(self):
        r = client.post("/api/run-scenario/blatant_bot")
        data = r.json()
        result = data["results"][0]
        assert result["honeypot"] is not None
        assert result["honeypot"]["trap_engaged"] is True

    def test_blatant_bot_generates_patch(self):
        r = client.post("/api/run-scenario/blatant_bot")
        data = r.json()
        result = data["results"][0]
        assert result["policy_patch"] is not None
        assert result["policy_patch"]["patch_id"].startswith("PATCH-")

    def test_blatant_bot_queues_hitl_email(self):
        r = client.post("/api/run-scenario/blatant_bot")
        queue = client.get("/api/queue").json()
        assert len(queue) >= 1
        assert queue[0]["status"] == "PENDING"

    def test_blatant_bot_capital_protected_nonzero(self):
        r = client.post("/api/run-scenario/blatant_bot")
        result = r.json()["results"][0]
        assert result["capital_protected"] > 0

    def test_blatant_bot_patch_not_auto_applied(self):
        """Critical: policy version must NOT change before human approval."""
        from aegis31 import policy as p
        old_version = p.CURRENT_POLICY["version"]
        client.post("/api/run-scenario/blatant_bot")
        new_version = p.CURRENT_POLICY["version"]
        assert old_version == new_version, "Patch must NOT auto-apply without HITL approval"


class TestScenario3FalsePositiveHuman:
    def test_vpn_human_routes_to_unsure(self):
        r = client.post("/api/run-scenario/false_positive_human")
        assert r.status_code == 200
        data = r.json()
        result = data["results"][0]
        assert result["router"]["state"] == "UNSURE"

    def test_vpn_human_no_honeypot_engaged(self):
        """Real humans must not be sent to honeypot."""
        r = client.post("/api/run-scenario/false_positive_human")
        result = r.json()["results"][0]
        # For UNSURE + WebAuthn pass, no honeypot should be engaged
        # (honeypot is None or trap_engaged is False)
        honeypot = result.get("honeypot")
        assert honeypot is None or not honeypot.get("trap_engaged", True)

    def test_vpn_human_no_patch_generated(self):
        """Cleared humans should not generate a policy patch."""
        r = client.post("/api/run-scenario/false_positive_human")
        result = r.json()["results"][0]
        assert result.get("policy_patch") is None


class TestScenario4Shapeshifter:
    def test_second_request_trapped_by_session(self):
        """After first blatant request, second (shapeshifted) request must also be BLATANT."""
        r = client.post("/api/run-scenario/shapeshifter")
        assert r.status_code == 200
        results = r.json()["results"]
        assert len(results) == 2
        assert results[0]["router"]["state"] == "BLATANT"
        assert results[1]["router"]["state"] == "BLATANT"


class TestScenario5EngineFailure:
    def test_circuit_breaker_flag_set(self):
        config.set_llm_available(False)
        r = client.post("/api/run-scenario/engine_failure")
        result = r.json()["results"][0]
        assert result["circuit_breaker_active"] is True

    def test_fallback_still_routes_correctly(self):
        config.set_llm_available(False)
        r = client.post("/api/run-scenario/engine_failure")
        result = r.json()["results"][0]
        # Should still route to BLATANT via deterministic rules
        assert result["router"]["state"] == "BLATANT"


class TestApprovalAPI:
    def test_approve_patch_updates_policy(self):
        client.post("/api/run-scenario/blatant_bot")
        queue = client.get("/api/queue").json()
        patch_id = queue[0]["patch_id"]

        from aegis31 import policy as p
        old_version = p.CURRENT_POLICY["version"]
        r = client.post(f"/api/approve/{patch_id}")
        assert r.status_code == 200
        assert r.json()["status"] == "approved"
        new_version = p.CURRENT_POLICY["version"]
        assert new_version != old_version

    def test_reject_patch_leaves_policy_unchanged(self):
        client.post("/api/run-scenario/blatant_bot")
        queue = client.get("/api/queue").json()
        patch_id = queue[0]["patch_id"]

        from aegis31 import policy as p
        old_version = p.CURRENT_POLICY["version"]
        r = client.post(f"/api/reject/{patch_id}")
        assert r.status_code == 200
        assert r.json()["status"] == "rejected"
        assert p.CURRENT_POLICY["version"] == old_version

    def test_approve_unknown_patch_returns_404(self):
        r = client.post("/api/approve/NONEXISTENT-PATCH-XYZ")
        assert r.status_code == 404

    def test_toggle_llm_endpoint(self):
        original = config.is_llm_available()
        r = client.post("/api/toggle-llm")
        assert r.status_code == 200
        assert r.json()["llm_available"] == (not original)
        # restore
        client.post("/api/toggle-llm")
