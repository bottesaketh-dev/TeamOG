"""
Aegis-31 — Unit Tests: Three-State Router
Tests all routing paths, rolling-window escalation, and scoring logic.
Run: pytest tests/test_router.py -v
"""
import pytest
from aegis31.models import IncomingRequest, TrafficState
from aegis31 import router as rt


def make_req(**kwargs) -> IncomingRequest:
    defaults = dict(
        session_id="TEST-SESS",
        source_ip="1.2.3.4",
        endpoint="/api/transfer",
        requests_per_minute=1.0,
        transaction_amount=100.0,
        browser_fingerprint_entropy=3.8,
        is_vpn=False,
        payload={},
        headers={},
    )
    defaults.update(kwargs)
    return IncomingRequest(**defaults)


@pytest.fixture(autouse=True)
def reset_session():
    """Reset session state between tests."""
    yield
    rt.reset_session("TEST-SESS")
    rt.reset_session("BOT-SESS")
    rt.reset_session("VPN-SESS")
    rt.reset_session("STEALTH-SESS")


# ── State 1: CLEAR ─────────────────────────────────────────────────────────

class TestClearRouting:
    def test_normal_human_request(self):
        req = make_req(requests_per_minute=2, transaction_amount=500)
        result = rt.route(req)
        assert result.state == TrafficState.CLEAR
        assert result.threat_score < 0.30

    def test_low_amount_request(self):
        req = make_req(requests_per_minute=1, transaction_amount=50)
        result = rt.route(req)
        assert result.state == TrafficState.CLEAR

    def test_routing_latency_under_5ms(self):
        req = make_req()
        result = rt.route(req)
        assert result.routing_latency_ms < 5.0, (
            f"Router took {result.routing_latency_ms:.2f}ms — must be < 5ms"
        )

    def test_score_breakdown_keys_present(self):
        req = make_req()
        result = rt.route(req)
        assert all(k in result.score_breakdown for k in
                   ["velocity", "amount", "fingerprint", "vpn", "payload", "session"])


# ── State 2: UNSURE ────────────────────────────────────────────────────────

class TestUnsureRouting:
    def test_vpn_user_mid_range(self):
        """VPN + moderate velocity + near-cap amount + slightly low fingerprint = UNSURE"""
        req = make_req(
            session_id="VPN-SESS",
            is_vpn=True,
            requests_per_minute=40,       # moderate — not bot, not clean
            transaction_amount=8000,      # high but under smurfing band
            browser_fingerprint_entropy=2.0,   # slightly low (suspicious)
        )
        result = rt.route(req)
        assert result.state == TrafficState.UNSURE, (
            f"Expected UNSURE, got {result.state} (score={result.threat_score:.3f})"
        )

    def test_score_in_unsure_band(self):
        req = make_req(
            session_id="VPN-SESS",
            is_vpn=True,
            requests_per_minute=40,
            transaction_amount=8000,
            browser_fingerprint_entropy=2.0,
        )
        result = rt.route(req)
        assert 0.30 <= result.threat_score < 0.75


# ── State 3: BLATANT ───────────────────────────────────────────────────────

class TestBlatantRouting:
    def setup_method(self):
        rt.reset_session("BOT-SESS")

    def test_high_velocity_bot(self):
        req = make_req(
            session_id="BOT-SESS",
            requests_per_minute=200,
            transaction_amount=9990,
            browser_fingerprint_entropy=0.8,
        )
        result = rt.route(req)
        assert result.state == TrafficState.BLATANT

    def test_high_velocity_bot_score_above_threshold(self):
        req = make_req(
            session_id="BOT-SESS",
            requests_per_minute=200,
            transaction_amount=9990,
            browser_fingerprint_entropy=0.5,
        )
        result = rt.route(req)
        assert result.threat_score >= 0.75

    def test_low_fingerprint_entropy_triggers_blatant(self):
        req = make_req(
            session_id="BOT-SESS",
            browser_fingerprint_entropy=0.3,
            requests_per_minute=200,   # max velocity so combined score > 0.75
            transaction_amount=9990,
        )
        result = rt.route(req)
        assert result.state == TrafficState.BLATANT


# ── Trapped session ────────────────────────────────────────────────────────

class TestTrappedSession:
    def setup_method(self):
        rt.reset_session("BOT-SESS")

    def test_trapped_session_stays_blatant(self):
        """Once trapped, all subsequent traffic from same session = BLATANT."""
        sess = "BOT-TRAP-UNIQUE"
        rt.reset_session(sess)
        req = make_req(
            session_id=sess,
            requests_per_minute=200,
            transaction_amount=9990,
            browser_fingerprint_entropy=0.5,
        )
        rt.route(req)  # initial blatant → traps session

        # Second request: looks totally clean but same session
        req2 = make_req(
            session_id=sess,
            requests_per_minute=1,
            transaction_amount=10,
            browser_fingerprint_entropy=4.5,
        )
        result2 = rt.route(req2)
        assert result2.state == TrafficState.BLATANT
        assert result2.threat_score == 1.0

    def test_manual_trap_function(self):
        rt.trap_session("BOT-SESS")
        req = make_req(session_id="BOT-SESS", requests_per_minute=1)
        result = rt.route(req)
        assert result.state == TrafficState.BLATANT


# ── Rolling window escalation ──────────────────────────────────────────────

class TestRollingWindowEscalation:
    def test_no_escalation_with_few_transactions(self):
        """3 transactions should not trigger escalation."""
        sess = "STEALTH-SESS"
        rt.reset_session(sess)
        import time
        for _ in range(3):
            req = make_req(session_id=sess, transaction_amount=9990, requests_per_minute=1)
            rt.route(req)
        assert not rt.check_rolling_window_escalation(sess)

    def test_escalation_triggers_at_10_transactions(self):
        """10 consecutive transactions should trigger rolling-window escalation."""
        sess = "STEALTH-SESS"
        rt.reset_session(sess)
        for _ in range(10):
            req = make_req(session_id=sess, transaction_amount=9990, requests_per_minute=1)
            rt.route(req)
        assert rt.check_rolling_window_escalation(sess)

    def test_smurfing_pattern_detected(self):
        """5 transactions of $9,000-$9,999 should be flagged as smurfing."""
        sess = "STEALTH-SESS"
        rt.reset_session(sess)
        for _ in range(5):
            req = make_req(session_id=sess, transaction_amount=9500, requests_per_minute=1)
            rt.route(req)
        assert rt.check_rolling_window_escalation(sess)


# ── Score components ───────────────────────────────────────────────────────

class TestScoreComponents:
    def test_vpn_adds_0_25(self):
        req_no_vpn = make_req(is_vpn=False, requests_per_minute=1, transaction_amount=100)
        req_vpn = make_req(session_id="VPN-SESS", is_vpn=True, requests_per_minute=1, transaction_amount=100)
        r1 = rt.route(req_no_vpn)
        r2 = rt.route(req_vpn)
        diff = r2.score_breakdown["vpn"] - r1.score_breakdown["vpn"]
        assert abs(diff - 0.25) < 0.01

    def test_injection_payload_raises_score(self):
        req_clean = make_req(payload={"amount": 100})
        req_inject = make_req(session_id="VPN-SESS", payload={"q": "UNION SELECT * FROM accounts"})
        r1 = rt.route(req_clean)
        r2 = rt.route(req_inject)
        assert r2.score_breakdown["payload"] > r1.score_breakdown["payload"]
