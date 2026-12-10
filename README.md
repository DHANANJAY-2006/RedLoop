# RedLoop

**Autonomous Red-vs-Blue security simulation and live Sigma rule verification.**

RedLoop runs an end-to-end adversarial detection loop in your browser: a **Red AI agent** probes an intentionally vulnerable web target, a **Blue AI agent** inspects the resulting HTTP access logs to author a Sigma detection rule, an inline **Verifier** scores the rule against attack and benign traffic, and an **Explainer** summarizes the run in plain English — all streamed live over Server-Sent Events (SSE).

---

## How It Works

1. **Red Agent** — Selects a supported attack technique (`SQL Injection`, `Path Traversal`, or `Credential Brute Force`) and fires sandboxed HTTP requests against an internal Flask target (`/t/*`) using a single `http_request` tool.
2. **Target App** — Every request is recorded as a structured JSON access log (`ts`, `src_ip`, `method`, `path`, `status`, `query`, `body_preview`, `user_agent`, `latency_ms`).
3. **Blue Agent** — Analyzes the attack logs alongside a sample of benign traffic and emits a Sigma YAML detection rule (`|contains`, `|startswith`, `|endswith`, `|re`).
4. **Verifier** — Evaluates the generated Sigma rule against the campaign's attack logs and a 200-entry benign corpus, reporting **True Positives (TP)**, **False Positives (FP)**, overall **Score** (`TP rate - FP rate`), and **Time-to-Detect**.
5. **Wizard Recap** — Summarizes the attack payload, detection signature, and rule accuracy once verification finishes.

---

## Project Structure

```text
RedLoop/
├── vercel.json             # Vercel Services config (Next.js frontend + FastAPI backend)
├── Dockerfile              # Container image for standalone backend deployment
├── fly.toml                # Fly.io backend configuration
├── .env.example            # Required and optional environment variables
├── backend/
│   ├── main.py             # FastAPI app, SSE /api/run endpoint, mounted /t target
│   ├── orchestrator.py     # Campaign pipeline, rate limiter, budget & replay fallback
│   ├── target.py           # Intentionally vulnerable Flask target (SQLi, traversal, brute force)
│   ├── verifier.py         # Inline Sigma rule parser and TP/FP scorer
│   ├── safety.py           # Per-IP rate limiting, daily token budget, replay loader
│   ├── agents/             # Red, Blue, and Explainer agent loops
│   ├── techniques/         # Attack technique prompts and success predicates
│   ├── corpus/             # 200-entry synthetic benign traffic corpus
│   └── replays/            # Recorded fallback campaigns (sqli, path_traversal, brute_force)
└── frontend/
    ├── app/                # Next.js 16 App Router pages and red-themed global styles
    ├── components/         # Live console, WebGL plasma background, panels, YAML viewer
    └── lib/useCampaign.ts  # SSE client hook and campaign state reducer
```

---

## Local Development

### Prerequisites
- **Python 3.12+**
- **Node.js 20+**
- An **Anthropic API key** (`ANTHROPIC_API_KEY`) for live agent runs (when rate-limited or over budget, recorded replays are served automatically).

### 1. Configure Environment
```bash
cp .env.example .env
# Add your ANTHROPIC_API_KEY in .env
```

### 2. Start the Backend
```bash
python3.12 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt
.venv/bin/uvicorn backend.main:app --host 127.0.0.1 --port 8080
```

### 3. Start the Frontend
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:3000`.

---

## Deployment (Vercel Services)

This repository includes [vercel.json](vercel.json) configured for **Vercel Services**:
- `frontend` (`frontend/`, Next.js) serves `/(.*)`
- `backend` (`backend/`, FastAPI) serves `/api/(.*)`
- The vulnerable `/t/*` target stays internal and is invoked in-process by the Red agent.

Set `ANTHROPIC_API_KEY` in your Vercel project's **Environment Variables** and deploy from the repository root (`./`).

---

## Disclaimer

All targets, logs, credentials, flags, and traffic corpora in RedLoop are synthetic and strictly sandboxed for detection engineering demonstrations and educational use.
