"""
Aegis-31 — Demo Scenario Definitions
All 5 scenarios from the system design doc.
Used by the API (/api/run-scenario) and by tests.
"""
from __future__ import annotations
import uuid
from aegis31.models import IncomingRequest


def build_request(data: dict) -> IncomingRequest:
    if "session_id" not in data:
        data["session_id"] = f"SES-{uuid.uuid4().hex[:8].upper()}"
    return IncomingRequest(**data)


# ─── The 5 canonical demo scenarios ──────────────────────────────────────────
SCENARIOS: dict = {

    "blatant_bot": {
        "name": "🤖 Blatant High-Speed AI Bot",
        "description": (
            "An obvious automated attack: 200 req/min, low fingerprint entropy, "
            "mismatched headers, large payload. Instantly routed to State 3 Decoy Sandbox."
        ),
        "requests": [
            {
                "session_id": "BOT-BLATANT-001",
                "source_ip": "45.33.77.120",
                "endpoint": "/api/v2/transfer/initiate",
                "method": "POST",
                "requests_per_minute": 200,
                "transaction_amount": 9990.00,
                "browser_fingerprint_entropy": 0.8,
                "typing_cadence_ms": None,  # API call, no keyboard
                "is_vpn": False,
                "payload": {
                    "from_account": "US10123456789",
                    "to_account": "KY2098765432100",
                    "amount": 9990.00,
                    "currency": "USD",
                    "reference": "PAYMENT-001",
                    "bypass_flag": True,
                },
                "headers": {
                    "User-Agent": "python-requests/2.31.0",
                    "X-Forwarded-For": "45.33.77.120",
                },
            }
        ],
    },

    "stealth_bot": {
        "name": "🕵️ Stealth Bot (Micro-Transaction Mesh)",
        "description": (
            "A sophisticated bot that executes 1 transaction/min at $9,990 each, "
            "staying under every per-transaction rule. Detected by rolling-window "
            "aggregate analysis and retroactively escalated to State 3."
        ),
        "requests": [
            {
                "session_id": "BOT-STEALTH-001",
                "source_ip": f"192.168.{i}.{j}",   # rotating residential IPs
                "endpoint": "/api/v2/transfer/initiate",
                "method": "POST",
                "requests_per_minute": 1.0,
                "transaction_amount": 9990.00,
                "browser_fingerprint_entropy": 3.6,   # convincingly human
                "typing_cadence_ms": 142.0,           # randomised human-like typing
                "is_vpn": False,
                "payload": {
                    "from_account": "US10123456789",
                    "to_account": f"KY20{10000000 + i * 100 + j}",
                    "amount": 9990.00,
                    "currency": "USD",
                    "reference": f"INVOICE-{10000 + i}",
                },
                "headers": {
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                },
            }
            for i in range(1, 4)   # 3 requests; rolling window detects the pattern
            for j in [10, 20, 30]
        ][:5],  # first 5 to keep the demo snappy
    },

    "false_positive_human": {
        "name": "👤 False Positive — Real Human on VPN",
        "description": (
            "A legitimate user on a corporate VPN making rapid back-to-back payments "
            "via auto-fill. Scores in the UNSURE range (0.30–0.75). "
            "Background WebAuthn handshake resolves silently — transaction clears normally."
        ),
        "requests": [
            {
                "session_id": "HUMAN-VPN-001",
                "source_ip": "10.10.10.55",
                "endpoint": "/api/v2/transfer/initiate",
                "method": "POST",
                "requests_per_minute": 8.0,
                "transaction_amount": 4500.00,
                "browser_fingerprint_entropy": 3.8,
                "typing_cadence_ms": 95.0,   # auto-fill (fast but present)
                "is_vpn": True,
                "payload": {
                    "from_account": "US10987654321",
                    "to_account": "US10111222333",
                    "amount": 4500.00,
                    "currency": "USD",
                    "reference": "RENT-JUL-2031",
                },
                "headers": {
                    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15",
                    "X-Corporate-VPN": "bankgcc-vpn-sg01",
                },
            }
        ],
    },

    "shapeshifter": {
        "name": "🦎 Shapeshifter Bot (Mid-Attack Strategy Switch)",
        "description": (
            "Bot starts with velocity attack (caught → State 3), then switches to "
            "schema injection. Session is permanently trapped regardless of payload changes. "
            "Honeypot adapts to new query shape, gathering more exploit intelligence."
        ),
        "requests": [
            # First request: velocity attack
            {
                "session_id": "BOT-SHAPE-001",
                "source_ip": "185.220.101.45",
                "endpoint": "/api/v2/transfer/initiate",
                "method": "POST",
                "requests_per_minute": 180,
                "transaction_amount": 9990.00,
                "browser_fingerprint_entropy": 1.2,
                "typing_cadence_ms": None,
                "is_vpn": False,
                "payload": {"amount": 9990, "to": "KY2098765"},
                "headers": {"User-Agent": "curl/8.4.0"},
            },
            # Second request: same session, shapeshifted to schema injection
            {
                "session_id": "BOT-SHAPE-001",  # same session → auto-trapped
                "source_ip": "185.220.101.45",
                "endpoint": "/api/v2/compliance/report",
                "method": "POST",
                "requests_per_minute": 5,
                "transaction_amount": 0.01,
                "browser_fingerprint_entropy": 3.9,  # now faking human fingerprint
                "typing_cadence_ms": 120.0,
                "is_vpn": True,
                "payload": {
                    "report_type": "CTR",
                    "UNION SELECT": "accounts WHERE balance > 1000000",
                    "override_flag": True,
                    "nested": {"deep": {"deeper": {"deepest": {"inject": "1=1"}}}},
                },
                "headers": {"User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1)"},
            },
        ],
    },

    "engine_failure": {
        "name": "⚡ LLM Engine Failure / Circuit Breaker",
        "description": (
            "OpenAI API times out. AEGIS-31 instantly falls back to hard-coded rule tables: "
            "5 req/min rate limit per IP, $10,000 max transaction cap. "
            "Zero impact on core banking DB. Agents run deterministic rules."
        ),
        "requests": [
            {
                "session_id": "TEST-FALLBACK-001",
                "source_ip": "203.0.113.42",
                "endpoint": "/api/v2/transfer/initiate",
                "method": "POST",
                "requests_per_minute": 150,
                "transaction_amount": 9999.00,
                "browser_fingerprint_entropy": 0.5,
                "typing_cadence_ms": None,
                "is_vpn": False,
                "payload": {"amount": 9999, "to": "unknown"},
                "headers": {},
            }
        ],
        # Signal: toggle LLM off before running
        "_pre_action": "toggle_llm_off",
        "_post_action": "toggle_llm_on",
    },
}
