"""
Aegis-31 — CLI Demo Runner
Runs all 5 scenarios against the live server and prints rich terminal output.
Usage:
    python tests/run_scenarios.py               # against running server
    python tests/run_scenarios.py --offline     # in-process (no server needed)
"""
from __future__ import annotations
import argparse
import asyncio
import json
import sys
import time


BANNER = """
╔══════════════════════════════════════════════════════════════════╗
║  🛡️  AEGIS-31 · Counter-Agentic Defense Grid · BFSI GCC 2031   ║
║         5-Scenario Live Demo Runner — INVENT'26 Hackathon        ║
╚══════════════════════════════════════════════════════════════════╝
"""

COLORS = {
    "red": "\033[91m", "green": "\033[92m", "yellow": "\033[93m",
    "cyan": "\033[96m", "magenta": "\033[95m", "bold": "\033[1m",
    "dim": "\033[2m", "reset": "\033[0m",
}


def c(text, *styles):
    return "".join(COLORS.get(s, "") for s in styles) + str(text) + COLORS["reset"]


def header(title, color="cyan"):
    line = "─" * 66
    print(f"\n{c(line, color)}")
    print(f"{c('  ' + title, 'bold', color)}")
    print(c(line, color))


def print_result(result: dict):
    router = result.get("router", {})
    state = router.get("state", "?")
    score = router.get("threat_score", 0)
    latency = result.get("total_latency_ms", 0)

    state_color = {"CLEAR": "green", "UNSURE": "yellow", "BLATANT": "red"}.get(state, "dim")

    print(f"  State: {c(state, 'bold', state_color)}  "
          f"Score: {c(f'{score:.3f}', 'bold')}  "
          f"Total Latency: {c(f'{latency:.1f}ms', 'dim')}")

    if result.get("circuit_breaker_active"):
        print(f"  {c('⚡ CIRCUIT BREAKER ACTIVE — deterministic fallback rules engaged', 'yellow', 'bold')}")

    honeypot = result.get("honeypot")
    if honeypot:
        print(f"  {c('🍯 Agent 1 (Honeypot)', 'cyan')}: Trap engaged → Ledger {honeypot['ledger_id']} "
              f"({honeypot['agent_latency_ms']:.1f}ms)")
        bal = honeypot['synthetic_response']['account']['balance']
        print(f"     {c('→ Attacker sees:', 'dim')} fake balance = ${bal:,.2f}")

    reverser = result.get("reverse_engineer")
    if reverser:
        exploit = reverser["exploit_type"].replace("_", " ")
        conf = reverser["confidence_score"] * 100
        print(f"  {c('🔬 Agent 2 (Reverser)', 'cyan')}: {c(exploit, 'bold')} — "
              f"confidence {c(f'{conf:.1f}%', 'bold')} ({reverser['agent_latency_ms']:.1f}ms)")
        print(f"     {c('→ Affected rule:', 'dim')} {reverser['affected_policy_rule']} "
              f"| {c(reverser['target_vulnerability'][:60] + '...', 'dim')}")

    patch = result.get("policy_patch")
    if patch:
        risk_color = {"LOW": "green", "MEDIUM": "yellow", "HIGH": "red", "CRITICAL": "magenta"}
        rc = risk_color.get(patch["risk_level"], "dim")
        print(f"  {c('🔧 Agent 3 (Patcher)', 'cyan')}: Patch {c(patch['patch_id'], 'bold')} "
              f"— Risk: {c(patch['risk_level'], rc, 'bold')} ({patch['agent_latency_ms']:.1f}ms)")

    hitl = result.get("hitl_email")
    if hitl:
        print(f"  {c('📧 HITL Email', 'magenta')}: Saved → {c(hitl.get('file_path', 'N/A'), 'dim')}")
        print(f"  {c('   ⚠️  Policy NOT changed — awaiting human approval', 'yellow', 'bold')}")

    capital = result.get("capital_protected", 0)
    if capital:
        print(f"  {c(f'💰 Capital protected: ${capital:,.0f}', 'green', 'bold')}")


async def run_inline():
    """Run all scenarios in-process without needing a server."""
    from aegis31 import config
    from aegis31.main import run_pipeline
    from aegis31.hitl import approval_store
    from tests.scenarios import SCENARIOS, build_request
    from aegis31.router import reset_session

    config.set_llm_available(False)  # always deterministic for demo

    for scenario_id, scenario in SCENARIOS.items():
        header(f"Scenario: {scenario['name']}")
        print(f"  {c(scenario['description'], 'dim')}\n")

        # Pre-action
        if scenario.get("_pre_action") == "toggle_llm_off":
            config.set_llm_available(False)
            print(f"  {c('⚡ Simulating LLM engine failure...', 'yellow')}")

        for req_data in scenario["requests"]:
            req = build_request(req_data)
            reset_session(req.session_id)
            t0 = time.perf_counter()
            result = await run_pipeline(req)
            elapsed = (time.perf_counter() - t0) * 1000
            print(f"\n  {c(f'Request → {req.endpoint} (from {req.source_ip})', 'bold')}")
            print_result(result.model_dump())

        # Post-action
        if scenario.get("_post_action") == "toggle_llm_on":
            config.set_llm_available(True)
            print(f"\n  {c('💡 LLM engine restored', 'green')}")

        approval_store.clear()
        print()

    # Approval demo
    header("HITL Approval Flow Demo", "magenta")
    print("  Running blatant_bot again to generate a HITL patch...\n")
    from tests.scenarios import SCENARIOS, build_request
    req = build_request(SCENARIOS["blatant_bot"]["requests"][0])
    result = await run_pipeline(req)
    queue = approval_store.list_pending()
    if queue:
        patch_id = queue[0]["patch_id"]
        from aegis31 import policy as p
        old_v = p.CURRENT_POLICY["version"]
        print(f"  Approving patch {c(patch_id, 'bold')}...")
        approval_store.approve(patch_id, "Approved during demo run")
        new_v = p.CURRENT_POLICY["version"]
        print(f"  {c('✅ Policy updated!', 'green', 'bold')} "
              f"Version: {c(old_v, 'dim')} → {c(new_v, 'green', 'bold')}")


def run_against_server(base_url: str = "http://localhost:8000"):
    """Run scenarios against a live server."""
    import httpx
    SCENARIO_IDS = ["blatant_bot", "stealth_bot", "false_positive_human",
                    "shapeshifter", "engine_failure"]

    for scenario_id in SCENARIO_IDS:
        r = httpx.post(f"{base_url}/api/run-scenario/{scenario_id}", timeout=30)
        if r.status_code != 200:
            print(f"  ERROR: {r.status_code} {r.text[:200]}")
            continue
        data = r.json()
        header(f"Scenario: {data['name']}")
        for result in data["results"]:
            print_result(result)

    queue = httpx.get(f"{base_url}/api/queue").json()
    if queue:
        header("HITL Approval Demo", "magenta")
        patch_id = queue[0]["patch_id"]
        print(f"  Approving patch {patch_id}...")
        r = httpx.post(f"{base_url}/api/approve/{patch_id}")
        print(f"  {c('✅ Approved! New policy version: ' + r.json().get('policy',{}).get('version','?'), 'green')}")


if __name__ == "__main__":
    print(BANNER)
    parser = argparse.ArgumentParser()
    parser.add_argument("--offline", action="store_true",
                        help="Run in-process without a server (no OpenAI key needed)")
    parser.add_argument("--url", default="http://localhost:8000",
                        help="Server URL (default: http://localhost:8000)")
    args = parser.parse_args()

    if args.offline:
        asyncio.run(run_inline())
    else:
        run_against_server(args.url)

    print(f"\n{c('═' * 68, 'cyan')}")
    print(c("  AEGIS-31 Demo Complete — All scenarios executed successfully.", "bold", "green"))
    print(c("  Open hitl_emails/ folder to view .eml files.", "dim"))
    print(c('═' * 68, 'cyan'))
