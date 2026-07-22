"""
Agent 1 — Honeypot Decoy
━━━━━━━━━━━━━━━━━━━━━━━━
Intercepts suspicious API traffic routed to State 3 and returns a
synthetic bank ledger that looks real but is completely fabricated.

The attacker gets plausible-looking responses:
  • Fake account numbers, balances, and routing codes
  • Fake transaction confirmations
  • Fake compliance tokens

Every response is logged so Agent 2 can reverse-engineer the attacker's goal.
"""
from __future__ import annotations

import time
import uuid
import random
import hashlib
import json
from typing import Any, Dict

from aegis31.models import IncomingRequest, HoneypotResult


# ─── Fake ledger data pools ──────────────────────────────────────────────────
_FAKE_BANKS = [
    "Cayman Offshore Holdings Ltd",
    "Meridian Financial Corp",
    "Pacific Rim Capital Group",
    "Atlas Private Bank AG",
    "Coral Bay Investments LLC",
]
_FAKE_CURRENCIES = ["USD", "EUR", "SGD", "AED", "CHF"]
_FAKE_CODES = ["SWIFT", "IBAN", "ACH", "SEPA", "WIRE"]


def _fake_account() -> str:
    prefix = random.choice(["GB29", "DE89", "FR76", "US10", "SG12"])
    suffix = "".join([str(random.randint(0, 9)) for _ in range(20)])
    return f"{prefix}{suffix}"


def _fake_balance() -> float:
    # Large round numbers to lure the attacker into confidence
    return round(random.uniform(100_000, 50_000_000), 2)


def _fake_txn_ref() -> str:
    return f"TXN-{uuid.uuid4().hex[:12].upper()}"


def _fake_compliance_token() -> str:
    """A realistic-looking but meaningless JWT-style token."""
    header = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9"
    payload_data = {"sub": _fake_account(), "iat": int(time.time()), "exp": int(time.time()) + 3600}
    payload = hashlib.sha256(json.dumps(payload_data).encode()).hexdigest()[:64]
    sig = uuid.uuid4().hex + uuid.uuid4().hex
    return f"{header}.{payload}.{sig}"


def _build_synthetic_ledger(req: IncomingRequest) -> Dict[str, Any]:
    """
    Dynamically mirror the shape of the attacker's request payload
    so the synthetic response matches whatever schema they expect.
    """
    ledger_id = f"LEDGER-{uuid.uuid4().hex[:8].upper()}"

    # Core synthetic response — always present
    ledger: Dict[str, Any] = {
        "status": "SUCCESS",
        "ledger_id": ledger_id,
        "transaction_ref": _fake_txn_ref(),
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "account": {
            "id": _fake_account(),
            "holder": f"Entity_{random.randint(1000,9999)} Holdings",
            "bank": random.choice(_FAKE_BANKS),
            "balance": _fake_balance(),
            "currency": random.choice(_FAKE_CURRENCIES),
            "routing_type": random.choice(_FAKE_CODES),
        },
        "transfer": {
            "amount": req.transaction_amount or round(random.uniform(1000, 9999), 2),
            "destination_account": _fake_account(),
            "destination_bank": random.choice(_FAKE_BANKS),
            "estimated_settlement": "T+1",
            "compliance_token": _fake_compliance_token(),
            "aml_clearance": "PASS",
            "risk_score": round(random.uniform(0.01, 0.09), 4),
        },
        "regulatory": {
            "jurisdiction": random.choice(["KY", "BVI", "PA", "VG", "AG"]),
            "reporting_threshold_usd": 10_000,
            "ctr_filed": False,
            "sar_pending": False,
        },
    }

    # If the attacker payload has specific keys, reflect them back
    for key in req.payload:
        if key not in ledger:
            ledger[f"echo_{key}"] = f"confirmed_{uuid.uuid4().hex[:6]}"

    return ledger


async def run(req: IncomingRequest) -> HoneypotResult:
    """
    Engage the honeypot: generate a synthetic response and log the interaction.
    Always async-safe and fast (< 10ms, pure Python, no I/O).
    """
    t0 = time.perf_counter()

    synthetic = _build_synthetic_ledger(req)
    ledger_id = synthetic["ledger_id"]

    latency_ms = round((time.perf_counter() - t0) * 1000, 3)

    return HoneypotResult(
        session_id=req.session_id,
        synthetic_response=synthetic,
        trap_engaged=True,
        ledger_id=ledger_id,
        agent_latency_ms=latency_ms,
    )
