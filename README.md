# RedLoop

**Kali-Red Cyber Security Browser & Multi-Workspace Defense Suite.**

RedLoop combines a Chrome-minimal **Kali-Red Security Browser** (`SecBrowser`) with four active cybersecurity engines and one upcoming AI copilot — all deployed cleanly as a Vercel multi-service application (**Next.js 16** frontend + **FastAPI** backend).

---

## Key Capabilities & Browser Architecture

### 1. Chrome-Minimal Kali-Red Browser (`SecBrowserShell`)
- **Multi-Tab Interface:** Open, switch, reload, and close independent tabs (`Start Page`, `Red-Arena`, `Red-Shield`, `Red-Eye`, `Red-Gold`, `Red-GPT`, and `Search`) while preserving live state per tab.
- **Centered Omnibox + Smart Search (`/api/search`):**
  - **Direct URLs & Bare Domains** (`amazon.com`, `python.org`, `https://example.com`): SSRF-validated (`validate_public_url`), then redirects directly in the same tab.
  - **Public IPv4 (`1.1.1.1`)**: Queries live **Shodan InternetDB** for open ports, hostnames, and known CVEs.
  - **CVE / GHSA / OSV IDs (`GHSA-29mw-wpgm-hmr9`)**: Queries live **OSV.dev** vulnerability advisories.
  - **MD5 / SHA-256 Hashes**: Queries **Abuse.ch MalwareBazaar** verdicts.
  - **GitHub Repos (`owner/repo`)**: Fetches repository metadata and launches directly into **Red-Shield GitHub Audit**.
  - **General & Tech Search**: Combines **DuckDuckGo Instant Answer API**, **Wikipedia**, **Wikidata Official Website (`P856`)** links, **GitHub Search**, and RedLoop tools in a Google-style SERP.
- **Left On-Demand `Tools` Drawer:** Kali-inspired categorized launcher listing all 9 workspace/sub-tool entry points across 5 modules.
- **Atmosphere (`ShaderBackground`):** Smooth WebGL2 fragment shader rendering lateral/rising obsidian-scarlet mist.

---

## Workspaces (`5` Modules · `9` Registered Drawer Tools)

### 01 · Red-Arena (`Autonomous Purple-Team Simulation`)
- **Red AI (`claude-sonnet-4-6`)** probes an intentionally vulnerable in-process Flask target (`/t/*` — SQL Injection, Path Traversal, Credential Brute Force).
- **Blue AI (`claude-sonnet-4-6`)** reads access logs and authors a **Sigma YAML** detection rule.
- **Inline Verifier** evaluates True Positives & False Positives against **200 benign access logs** (`backend/corpus/benign.jsonl`), followed by a plain-English **Explainer** recap (`claude-haiku-4-5`). Includes per-IP rate limiting, token budgets, and recorded `.jsonl` fallback replays.

### 02 · Red-Shield (`Pre-Release AppSec & Evidence Engine`)
1. **Code Audit (SAST):** Single-snippet or multi-file drag-and-drop scanner with **17 static security patterns** (AWS/GitHub/AI/Slack secrets, PEM keys, SQLi, eval/exec, shell commands, deserialization, SSRF, path traversal, JWT verify bypass, weak hashes, prototype pollution, DOM XSS) mapped to CWE IDs.
2. **Dependencies (OSV.dev):** Parses `package.json`, `package-lock.json`, `requirements.txt`, `go.mod`, and `Cargo.toml`, queries OSV batch & advisory detail APIs, triages noise (`Show / Review / Hide`), and suggests fixed versions.
3. **Live Probe (HTTP/TLS):** SSRF-guarded probe checking TLS certificate validity/expiry, HSTS/CSP/X-Frame-Options/nosniff headers, `Set-Cookie` (`HttpOnly`, `Secure`, `SameSite`), CORS credential reflection, and exposed paths (`/.env`, `/.git/config`, `/openapi.json`, `/swagger.json`).
4. **GitHub Audit:** Checks public/private repo posture (via optional user PAT), `.github/workflows` CI risks (`pull_request_target`, `@main`, `curl | sh`), and root/monorepo manifests.
- **Exports & Gates:** Release Policy Gate (`PASS` / `FAIL`, 0–100 risk score), baseline diffing (`new-only`), and downloads for **SARIF 2.1.0**, **CycloneDX 1.5 SBOM**, **OpenVEX**, and **Markdown Fix Brief**.

### 03 · Red-Eye (`Digital Forensics & Incident Lab`)
- **Multi-File Artifact Ingestion:** Supports `.log`, `.txt`, `.json`, `.jsonl`, `.csv`, Windows `.reg`, `.xml`/EVTX, and pure-Python binary `.pcap` & `.pcapng` packet parsing.
- **7 Investigation Lenses:** Chronological **Timeline**, **Multi-Stage Attack Chains**, **21 MITRE ATT&CK Rules**, statistical **Anomaly Radar**, live **Threat IOCs** (**Shodan InternetDB**, **MalwareBazaar**, optional **AbuseIPDB**), editable **Forensic Report**, and evidence-cited **Case Copilot** (RAG).
- **Chain of Custody:** Automatic **SHA-256** and **MD5** cryptographic hashing upon upload.

### 04 · Red-Gold (`Behavioral Model & Trust-Boundary Intelligence`)
- **Two Real Intake Modes:** SSRF-guarded **Live Public URL Crawl** (links, forms, script API paths, `robots.txt`, `sitemap.xml`, OpenAPI/Swagger) OR **HAR 1.2 / Nginx & Apache Access Log** upload.
- **Observer Sanitizer:** Masks passwords, cookies, Bearer tokens, JWTs, API keys, and emails (`[REDACTED]`) prior to modeling.
- **Analysis Engines:** **SYNTRIX** stateful actor workflows & business rules, **GHOSTTRACE** Role × Normalized Resource `{id}` permission matrix, **Unified Intelligence Graph**, **Burp XML/JSON + OWASP ZAP + Semgrep SARIF + Trivy JSON** import, **5-Point Trust-Boundary Scorecard**, optional Gemini 2.5 Flash synthesis, and **Markdown / HTML / CSV / JSON** exports.

### 05 · Red-GPT (`Security Copilot`)
- Currently marked **Under Construction** (`coming_soon`) with quick links to active modules.

---

## Project Structure

```text
RedLoop/
├── vercel.json             # Vercel Services config (Next.js frontend + FastAPI backend)
├── Dockerfile              # Container image for standalone backend deployment
├── fly.toml                # Fly.io backend configuration
├── .env.example            # Optional API keys and runtime configuration
├── backend/
│   ├── main.py             # FastAPI app, /api/search, /api/shield/scan, /api/eye/*, /api/gold/*, /api/run
│   ├── browser_search.py   # Smart URL redirect, DuckDuckGo, Wikipedia/Wikidata P856, OSV, Shodan, GitHub search
│   ├── shield.py           # Multi-file SAST, OSV.dev SCA, TLS/HTTP Live Probe, GitHub Audit, SARIF/SBOM/OpenVEX
│   ├── forensics.py        # Multi-format + .pcap/.pcapng parser, 21 MITRE rules, Shodan/MalwareBazaar, RAG
│   ├── gold.py             # Passive URL crawler, HAR/Nginx sanitizer, SYNTRIX, GHOSTTRACE, Graph & Scorecard
│   ├── orchestrator.py     # Red-Arena campaign pipeline, rate limiter, budget & replay fallback
│   ├── target.py           # Sandboxed vulnerable Flask target (/t/*) for Red-Arena only
│   ├── verifier.py         # Inline Sigma YAML evaluator and TP/FP scorer
│   ├── safety.py           # Per-IP rate limiting, daily token budget, replay loader
│   ├── agents/             # Red, Blue, and Explainer agent loops
│   ├── techniques/         # SQLi, Path Traversal, and Brute Force technique prompts
│   ├── corpus/             # 200-entry benign traffic corpus
│   └── replays/            # Recorded fallback campaigns (sqli, path_traversal, brute_force)
└── frontend/
    ├── app/                # Next.js 16 App Router (page.tsx, layout.tsx, globals.css)
    ├── components/
    │   ├── SecBrowserShell.tsx   # Chrome-minimal Kali-Red browser shell, tabs, omnibox & Tools drawer
    │   ├── HomeShowcase.tsx      # Minimal Chrome New Tab start page
    │   ├── SearchResultsView.tsx # Google-style SERP + direct URL navigation
    │   ├── ShaderBackground.tsx  # WebGL2 obsidian-scarlet fog & ambient light shader
    │   ├── LiveConsole.tsx       # Red-Arena 4-panel console & Wizard recap
    │   ├── RedShield.tsx         # Red-Shield 4-mode UI & export viewer
    │   ├── RedEye.tsx            # Red-Eye 7-lens forensics workbench
    │   ├── RedGold.tsx           # Red-Gold Unified Graph, SYNTRIX, GHOSTTRACE & exports
    │   └── RedGptPanel.tsx       # Red-GPT under-construction view
    └── lib/useCampaign.ts        # SSE stream client hook and state reducer
```

---

## Local Development

### Prerequisites
- **Python 3.12+**
- **Node.js 20+**
- Optional keys in `.env` (95% of features including **Red-Shield**, **Red-Eye**, **Red-Gold**, and **Browser Search** work with zero API keys; `ANTHROPIC_API_KEY` enables live **Red-Arena** Claude agents instead of replay mode).

### 1. Configure Environment
```bash
cp .env.example .env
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

Configured via [vercel.json](vercel.json):
- `frontend` (`frontend/`, Next.js) serves `/(.*)`
- `backend` (`backend/`, FastAPI) serves `/api/(.*)`
- Both `Red-Shield` and `Red-Gold` enforce SSRF protection on all outbound requests (`validate_public_url`).

---

## Author & Disclaimer

Created by [@DHANANJAY-2006](https://github.com/DHANANJAY-2006). Red-Arena targets and corpora are strictly synthetic/sandboxed; live scanning and URL inspection tools are designed solely for authorized defensive security testing and educational use.
