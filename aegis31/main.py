"""
Aegis-31 — FastAPI Application
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
REST API + WebSocket for live agent log streaming.

Endpoints:
  POST /api/request           — Submit a request through the full pipeline
  GET  /api/policy            — Current policy state
  GET  /api/queue             — List pending HITL patches
  POST /api/approve/{id}      — Approve a patch (named officer action)
  POST /api/reject/{id}       — Reject a patch
  GET  /api/scenarios         — List all built-in demo scenarios
  POST /api/run-scenario/{n}  — Execute a named demo scenario
  POST /api/toggle-llm        — Toggle LLM on/off (circuit breaker demo)
  WS   /ws/logs               — Live log stream (WebSocket)
  GET  /                      — Serve the frontend dashboard
"""
from __future__ import annotations

import asyncio
import json
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Set

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from aegis31 import config
from aegis31.models import (
    IncomingRequest, PipelineResult, ApprovalAction,
    LogEntry, TrafficState
)
from aegis31.router import route, check_rolling_window_escalation, trap_session
from aegis31.agents import agent1_honeypot, agent2_reverser, agent3_patcher
from aegis31.hitl import email_service, approval_store
from aegis31.policy import get_policy_snapshot


# ─── WebSocket connection manager ────────────────────────────────────────────
class ConnectionManager:
    def __init__(self):
        self.active: Set[WebSocket] = set()

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.active.add(ws)

    def disconnect(self, ws: WebSocket):
        self.active.discard(ws)

    async def broadcast(self, entry: LogEntry):
        dead = set()
        for ws in self.active:
            try:
                await ws.send_text(entry.model_dump_json())
            except Exception:
                dead.add(ws)
        self.active -= dead


manager = ConnectionManager()


async def log(source, level, message, data=None):
    entry = LogEntry(source=source, level=level, message=message, data=data)
    await manager.broadcast(entry)


# ─── App ─────────────────────────────────────────────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI):
    # Create email output dir
    Path(config.HITL_EMAIL_DIR).mkdir(parents=True, exist_ok=True)
    await log("SYSTEM", "INFO", "🛡️ AEGIS-31 Defense Grid Online", {"version": "2031.07.0"})
    yield


app = FastAPI(
    title="AEGIS-31 Counter-Agentic Defense Grid",
    description="Multi-agent BFSI security system with honeypot, adversarial AI reverse-engineering, and human-in-the-loop policy approval.",
    version="2031.07.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ─── Core pipeline ───────────────────────────────────────────────────────────
async def run_pipeline(req: IncomingRequest) -> PipelineResult:
    t_total = time.perf_counter()

    await log("SYSTEM", "INFO", f"📡 Incoming request from {req.source_ip}", {
        "session_id": req.session_id,
        "endpoint": req.endpoint,
        "amount": req.transaction_amount,
        "rpm": req.requests_per_minute,
    })

    # ── STEP 0: Check LLM / circuit breaker ──────────────────────────────────
    circuit_breaker = not config.is_llm_available()
    if circuit_breaker:
        await log("SYSTEM", "WARN", "⚡ Circuit breaker ACTIVE — LLM unavailable, using deterministic fallback rules")

    # ── STEP 1: Route ─────────────────────────────────────────────────────────
    router_result = route(req)
    await log(
        "DEFENDER", "INFO",
        f"🔀 Router: score={router_result.threat_score:.3f} → State {router_result.state.value}",
        router_result.model_dump(),
    )

    # CLEAR: execute in production, async monitoring in background
    if router_result.state == TrafficState.CLEAR:
        await log("DEFENDER", "SUCCESS", "✅ State 1 (CLEAR) — Routing to Production Bank DB")

        # Async rolling-window check (non-blocking)
        asyncio.create_task(
            _async_rolling_check(req, router_result)
        )

        total_ms = round((time.perf_counter() - t_total) * 1000, 3)
        return PipelineResult(
            request=req,
            router=router_result,
            total_latency_ms=total_ms,
            circuit_breaker_active=circuit_breaker,
            summary=f"Request cleared. Executing in production. Async monitoring active.",
        )

    # UNSURE: dual-execution with background WebAuthn check
    if router_result.state == TrafficState.UNSURE:
        await log("DEFENDER", "WARN", "⚠️ State 2 (UNSURE) — Dual-execution with background WebAuthn verification")
        # Simulate WebAuthn challenge (200ms background check)
        await asyncio.sleep(0.05)  # simulated async check
        webauthn_pass = req.typing_cadence_ms is not None or req.is_vpn
        if webauthn_pass:
            await log("DEFENDER", "SUCCESS", "🔐 WebAuthn/biometric check passed — clearing transaction")
            total_ms = round((time.perf_counter() - t_total) * 1000, 3)
            return PipelineResult(
                request=req,
                router=router_result,
                total_latency_ms=total_ms,
                circuit_breaker_active=circuit_breaker,
                summary="WebAuthn challenge passed. Transaction cleared in dual-execution mode.",
            )
        else:
            await log("DEFENDER", "ALERT", "🚨 WebAuthn failed — escalating to State 3")
            trap_session(req.session_id)
            router_result.state = TrafficState.BLATANT
            router_result.threat_score = 1.0

    # BLATANT: full agent pipeline
    await log("ATTACKER", "ALERT",
              f"🤖 Malicious session detected — engaging honeypot trap",
              {"session": req.session_id})

    # ── STEP 2: Agent 1 — Honeypot ────────────────────────────────────────────
    await log("DEFENDER", "INFO", "🍯 Agent 1 (Honeypot): Generating synthetic bank ledger...")
    honeypot = await agent1_honeypot.run(req)
    await log("DEFENDER", "SUCCESS",
              f"🍯 Agent 1 complete — Trap engaged. Ledger ID: {honeypot.ledger_id} ({honeypot.agent_latency_ms:.1f}ms)",
              {"ledger_id": honeypot.ledger_id})

    await log("ATTACKER", "INFO",
              f"💸 Bot received synthetic response: balance=${honeypot.synthetic_response['account']['balance']:,.2f}",
              {"synthetic_account": honeypot.synthetic_response["account"]["id"]})

    # ── STEP 3: Agent 2 — Reverse Engineer ───────────────────────────────────
    await log("DEFENDER", "INFO",
              f"🔬 Agent 2 (Reverser): Analysing attacker payload with {'LLM' if config.is_llm_available() else 'deterministic rules'}...")
    analysis = await agent2_reverser.run(req, honeypot)
    await log("DEFENDER", "ALERT",
              f"🔬 Agent 2 complete — Exploit: {analysis.exploit_type} | Confidence: {analysis.confidence_score*100:.1f}% ({analysis.agent_latency_ms:.1f}ms)",
              analysis.model_dump())

    await log("ATTACKER", "WARN",
              f"🎯 Attacker goal decoded: {analysis.attacker_goal}")

    # ── STEP 4: Agent 3 — Protocol Compiler ───────────────────────────────────
    await log("DEFENDER", "INFO",
              f"🔧 Agent 3 (Patcher): Compiling policy patch for rule {analysis.affected_policy_rule}...")
    patch = await agent3_patcher.run(req, analysis)
    await log("DEFENDER", "SUCCESS",
              f"🔧 Agent 3 complete — Patch {patch.patch_id} | Risk: {patch.risk_level} ({patch.agent_latency_ms:.1f}ms)",
              patch.model_dump())

    # ── STEP 5: HITL Email ─────────────────────────────────────────────────────
    await log("HITL", "INFO",
              f"📧 Drafting HITL email to {config.HITL_COMPLIANCE_NAME}...")
    hitl_email = await email_service.draft_and_save(patch, analysis)
    approval_store.enqueue(hitl_email, patch, analysis)
    await log("HITL", "ALERT",
              f"📧 Email saved → {hitl_email.file_path}\n   Patch {patch.patch_id} awaiting approval — policy NOT yet changed.",
              {"patch_id": patch.patch_id, "to": hitl_email.to_email})

    capital = req.transaction_amount * max(1, int(req.requests_per_minute / 2))
    total_ms = round((time.perf_counter() - t_total) * 1000, 3)

    return PipelineResult(
        request=req,
        router=router_result,
        honeypot=honeypot,
        reverse_engineer=analysis,
        policy_patch=patch,
        hitl_email=hitl_email,
        total_latency_ms=total_ms,
        capital_protected=min(capital, 50_000_000),
        circuit_breaker_active=circuit_breaker,
        summary=(
            f"Attack trapped. Exploit: {analysis.exploit_type}. "
            f"Patch {patch.patch_id} queued for human review. "
            f"Capital protected: ${capital:,.0f}."
        ),
    )


async def _async_rolling_check(req: IncomingRequest, router_result):
    """Background task: check if a CLEAR session accumulated suspicious aggregate behaviour."""
    await asyncio.sleep(1)  # simulate 1-second async audit delay
    if check_rolling_window_escalation(req.session_id):
        await log("DEFENDER", "ALERT",
                  f"📈 Rolling-window anomaly detected on session {req.session_id} — retroactive escalation to State 3",
                  {"session_id": req.session_id})
        trap_session(req.session_id)
        # Synthesise a fake re-request for the full pipeline
        escalated_req = req.model_copy(update={"requests_per_minute": 60.0})
        honeypot = await agent1_honeypot.run(escalated_req)
        analysis = await agent2_reverser.run(escalated_req, honeypot)
        # Override to MICRO_TRANSACTION_MESH for rolling-window scenario
        analysis.exploit_type = "MICRO_TRANSACTION_MESH"
        analysis.affected_policy_rule = "R-101"
        patch = await agent3_patcher.run(escalated_req, analysis)
        hitl_email = await email_service.draft_and_save(patch, analysis)
        approval_store.enqueue(hitl_email, patch, analysis)
        await log("HITL", "ALERT",
                  f"📧 Retroactive HITL patch queued: {patch.patch_id} — stealth bot unmasked after rolling-window analysis")


# ─── API Routes ──────────────────────────────────────────────────────────────

@app.post("/api/request", response_model=dict)
async def submit_request(req: IncomingRequest):
    result = await run_pipeline(req)
    return result.model_dump()


@app.get("/api/policy")
async def get_policy():
    return get_policy_snapshot()


@app.post("/api/reset-policy")
async def reset_policy_endpoint():
    from aegis31.policy import reset_policy
    reset_policy()
    await log("SYSTEM", "INFO", "🔄 Policy reset to baseline configuration")
    return {"status": "reset_successful", "policy": get_policy_snapshot()}


@app.get("/api/queue")
async def get_queue():
    return approval_store.list_pending()


@app.post("/api/approve/{patch_id}")
async def approve_patch(patch_id: str, action: ApprovalAction = None):
    notes = action.reviewer_notes if action else ""
    ok = approval_store.approve(patch_id, notes)
    if not ok:
        raise HTTPException(404, "Patch not found")
    await log("HITL", "SUCCESS",
              f"✅ Patch {patch_id} APPROVED by {config.HITL_COMPLIANCE_NAME} — Policy updated",
              {"patch_id": patch_id})
    return {"status": "approved", "patch_id": patch_id, "policy": get_policy_snapshot()}


@app.post("/api/reject/{patch_id}")
async def reject_patch(patch_id: str, action: ApprovalAction = None):
    notes = action.reviewer_notes if action else ""
    ok = approval_store.reject(patch_id, notes)
    if not ok:
        raise HTTPException(404, "Patch not found")
    await log("HITL", "WARN",
              f"❌ Patch {patch_id} REJECTED by {config.HITL_COMPLIANCE_NAME} — Policy unchanged",
              {"patch_id": patch_id})
    return {"status": "rejected", "patch_id": patch_id}


@app.get("/api/scenarios")
async def list_scenarios():
    from tests.scenarios import SCENARIOS
    return [{"id": k, "name": v["name"], "description": v["description"]} for k, v in SCENARIOS.items()]


@app.post("/api/run-scenario/{scenario_id}")
async def run_scenario(scenario_id: str):
    try:
        from tests.scenarios import SCENARIOS, build_request
    except ImportError:
        raise HTTPException(500, "Scenarios module not found")

    if scenario_id not in SCENARIOS:
        raise HTTPException(404, f"Unknown scenario: {scenario_id}")

    scenario = SCENARIOS[scenario_id]
    requests = scenario["requests"]

    await log("SYSTEM", "INFO", f"▶️ Running scenario: {scenario['name']}", {"id": scenario_id})

    results = []
    for req_data in requests:
        req = build_request(req_data)
        result = await run_pipeline(req)
        results.append(result.model_dump())
        if len(requests) > 1:
            await asyncio.sleep(0.1)

    return {"scenario": scenario_id, "name": scenario["name"], "results": results}


@app.post("/api/toggle-llm")
async def toggle_llm(body: dict = None):
    """Toggle the LLM circuit breaker on/off for the engine-failure demo."""
    current = config.is_llm_available()
    config.set_llm_available(not current)
    new_state = config.is_llm_available()
    await log("SYSTEM",
              "WARN" if not new_state else "SUCCESS",
              f"{'⚡ LLM circuit breaker ACTIVATED — falling back to deterministic rules' if not new_state else '💡 LLM circuit breaker CLEARED — AI agents restored'}")
    return {"llm_available": new_state}


@app.get("/api/status")
async def status():
    return {
        "status": "online",
        "version": "2031.07.0",
        "llm_available": config.is_llm_available(),
        "llm_model": config.OPENAI_MODEL,
        "pending_patches": len(approval_store.list_pending()),
        "policy_version": get_policy_snapshot()["version"],
    }


# ─── WebSocket ───────────────────────────────────────────────────────────────
@app.websocket("/ws/logs")
async def websocket_logs(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        # Send greeting
        greeting = LogEntry(
            source="SYSTEM", level="INFO",
            message="🛡️ Connected to AEGIS-31 live log stream. Waiting for traffic..."
        )
        await websocket.send_text(greeting.model_dump_json())
        # Keep alive
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)


# ─── Frontend ─────────────────────────────────────────────────────────────────
FRONTEND_DIR = Path(__file__).parent.parent / "frontend"

@app.get("/")
async def serve_frontend():
    index = FRONTEND_DIR / "index.html"
    if index.exists():
        return FileResponse(str(index))
    return JSONResponse({"message": "AEGIS-31 API is running. Place frontend/index.html to serve the dashboard."})


# ─── Entry point ─────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "aegis31.main:app",
        host=config.HOST,
        port=config.PORT,
        reload=config.DEBUG,
        log_level="info",
    )
