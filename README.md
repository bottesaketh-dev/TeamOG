# 🛡️ AEGIS-31 — Counter-Agentic Defense Swarm & Adversarial Honeypot
### INVENT'26 Hackathon · Prompt C (2031 Vision) × BFSI GCC

> *"In 2031, financial fraud is no longer committed by humans — it's executed by autonomous AI swarms.  
> AEGIS-31 fights AI with AI."*

---

## 🏗️ Architecture

```
Incoming API Request
        │
        ▼
┌─────────────────────────────────────────┐
│     Three-State Router (<5ms)           │
│  Score < 0.30 → State 1 (CLEAR)        │
│  Score 0.30–0.75 → State 2 (UNSURE)    │
│  Score > 0.75 → State 3 (BLATANT)      │
└──────────────┬──────────────────────────┘
               │ State 3 / UNSURE-failed
               ▼
        [Agent 1: Honeypot]        ← Synthetic bank ledger
               │
        [Agent 2: Reverser]        ← LLM exploit analysis
               │
        [Agent 3: Patcher]         ← JSON policy patch
               │
        [HITL Email Gate]          ← Human must approve
               │
    ┌──────────┴──────────┐
   Approve               Reject
    │                       │
  Policy updated      Policy unchanged
```

## 📁 Project Structure

```
hackathon/
├── aegis31/
│   ├── main.py              # FastAPI app — REST + WebSocket
│   ├── router.py            # Three-State deterministic router
│   ├── policy.py            # Live policy state + root-cause mapping
│   ├── models.py            # Pydantic data models
│   ├── config.py            # Settings from .env
│   ├── agents/
│   │   ├── agent1_honeypot.py   # Synthetic bank ledger generator
│   │   ├── agent2_reverser.py   # LLM exploit classifier + fallback
│   │   └── agent3_patcher.py    # JSON policy patch compiler
│   └── hitl/
│       ├── email_service.py     # .eml file generator (root cause + diff)
│       └── approval_store.py    # In-memory HITL approval queue
├── tests/
│   ├── scenarios.py         # 5 canonical demo scenarios
│   ├── test_router.py       # Router unit tests
│   ├── test_agents.py       # Agent pipeline integration tests
│   ├── test_hitl.py         # HITL email + approval tests
│   ├── test_scenarios.py    # End-to-end API tests
│   └── run_scenarios.py     # CLI demo runner
├── frontend/
│   └── index.html           # Dashboard (vanilla JS + WebSocket)
├── hitl_emails/             # .eml files created at runtime
├── .env                     # Add your OpenAI key here
└── requirements.txt
```

## 🚀 Quick Start

### 1. Install dependencies
```bash
cd e:\hackathon
pip install -r requirements.txt
```

### 2. Add your OpenAI API key
Edit `.env`:
```
OPENAI_API_KEY=sk-your-key-here
```

### 3. Start the server
```bash
python -m aegis31.main
```
Server runs at → **http://localhost:8000**  
API docs → **http://localhost:8000/docs**  
Dashboard → Open `frontend/index.html` in your browser

### 4. Run the demo (CLI — no browser needed)
```bash
# Offline mode (no API key needed, uses deterministic rules)
python tests/run_scenarios.py --offline

# Against live server (uses real LLM if key is set)
python tests/run_scenarios.py
```

### 5. Run all tests
```bash
pytest tests/ -v
```

---

## 🎯 The 5 Demo Scenarios

| # | Scenario | Initial State | Detection | Resolution |
|---|----------|--------------|-----------|------------|
| 1 | **Blatant Bot** (200 rpm) | State 3 | Velocity + fingerprint | Honeypot → Agent pipeline → HITL |
| 2 | **Stealth Bot** ($9,990 × 10) | State 1 → State 3 | Rolling-window escalation | Retroactive HITL patch |
| 3 | **False Positive Human** (VPN) | State 2 | WebAuthn handshake | Silently cleared |
| 4 | **Shapeshifter** (mid-attack switch) | State 3 (locked) | Session memory | Sandbox adapts, collects intel |
| 5 | **Engine Failure** (LLM crash) | Fallback | Circuit breaker | Hard-coded rate limits |

---

## 🔑 Key Design Decisions

### Human-in-the-Loop (NOT Auto-Patch)
Agent 3 **never** auto-applies a policy. It:
1. Drafts a rich HTML email to the named compliance officer
2. Highlights exactly which rule was too permissive and why (root cause)
3. Shows a JSON diff (current vs. proposed rule)
4. Waits for explicit **Approve** or **Reject**

The `.eml` files are saved to `hitl_emails/` and can be opened in any mail client.

### LLM with Deterministic Fallback
- **Primary**: GPT-4o-mini generates exploit classification + policy patches
- **Fallback**: Rule tables take over instantly when LLM times out (>5s)
- The circuit breaker test scenario demos this explicitly

### Three-State Router (< 5ms, no LLM)
Pure Python scoring across 6 weighted dimensions:
velocity · amount · fingerprint entropy · VPN flag · payload anomaly · session history

---

## 🔌 API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/request` | Submit a request through the full pipeline |
| `GET`  | `/api/policy` | Current live policy JSON |
| `GET`  | `/api/queue` | List pending HITL patches |
| `POST` | `/api/approve/{id}` | Approve a patch (applies it) |
| `POST` | `/api/reject/{id}` | Reject a patch |
| `POST` | `/api/run-scenario/{id}` | Execute a named scenario |
| `POST` | `/api/toggle-llm` | Toggle LLM circuit breaker |
| `WS`   | `/ws/logs` | Live agent log stream |

---

## 🎬 Guided Tour
Click **"🎬 Guided Tour"** in the dashboard for an 8-step automated walkthrough that:
- Clicks scenarios automatically
- Shows an animated cursor highlighting each component
- Opens the HITL email preview
- Explains every step with specific insights for judges

---

## 🧪 Test Results
```
tests/test_router.py     — 12 tests (routing states, trapped sessions, score components)
tests/test_agents.py     — 20 tests (all 3 agents, full chain, LLM fallback)
tests/test_hitl.py       — 14 tests (email generation, .eml files, approval, policy mutation)
tests/test_scenarios.py  — 18 tests (full API pipeline, 5 scenarios, HITL API)
```

---

## 💡 Judge Pitch (30 seconds)

> "In 2031 bank fraud is autonomous AI swarms hitting APIs at machine speed.
> AEGIS-31 fights AI with AI — we don't block suspicious traffic, we **decoy it** into a
> synthetic ledger so real customers never slow down. We then **reverse-engineer** the
> attacker's intent with GPT-4o-mini and **compile a policy patch** — but we stop there.
> No patch goes live until a named compliance officer sees exactly which rule failed and why,
> and explicitly approves it. AI speed, human accountability, zero capital lost."
