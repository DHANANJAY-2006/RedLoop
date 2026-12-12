# RedLoop

**Cybersecurity-Native Desktop Browser & Defense Suite.**

RedLoop combines a real **Chromium-powered Electron desktop browser** (`BaseWindow` + `WebContentsView`) with five deeply engineered, lazy-loaded cybersecurity workspaces — backed by **Python FastAPI** and **SearXNG** running in **Docker Desktop**.

---

## Architecture

- **Desktop Browser Engine (`electron/`, TypeScript):** Uses Electron `BaseWindow` + `WebContentsView` to render live websites natively inside RedLoop tabs while keeping the UI chrome and security HUD responsive.
- **Browser UI & Chrome (`frontend/`, TypeScript + Next.js 16 + React 19):** Chrome-minimal tab bar, omnibox, Tools drawer, and lazy-loaded security workspaces (`next/dynamic`).
- **Security & Search Engine (`backend/`, Python 3.12 + FastAPI):** Powers scanning, forensics, traffic boundary modeling, search, and Security Copilot.
- **Docker Stack (`docker-compose.yml`):** Runs `backend` (`:8080`), `searxng` (`:8888`, unlimited private search with zero API limits), and `frontend` (`:3000`).

---

## Browser-Native Cybersecurity Features

1. **Real Chromium Multi-Tab Engine (`BaseWindow` + `WebContentsView`):** Opens real `http://` and `https://` websites right inside RedLoop tabs alongside security workspaces, with native Back/Forward/Reload and Chromium DevTools (`</>`).
2. **Live Traffic Capture (`session.webRequest`) → Traffic Analyzer:** Toggle **Capture** (`REC`) in the toolbar while browsing to record live HTTP requests/headers (sensitive tokens/cookies redacted) and pipe them straight into **Traffic Analyzer** with one click — no manual `.har` export needed.
3. **Live Page Header Security Grade (`A`–`F`):** Automatically inspects main-frame response headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Set-Cookie` flags, CORS, `Server` leakage) and lets you send the active URL straight to **AppSec Scanner**, **Traffic Analyzer**, or **Security Copilot**.
4. **Isolated Ephemeral Sandbox Tabs (`+ ISO`):** Opens an in-memory Chromium session partition with zero shared cookies, localStorage, or disk cache for testing targets safely.
5. **Smart Security Omnibox (`/api/search`):**
   - Direct URLs / bare domains (`owasp.org`, `https://example.com`) open directly in the browser tab.
   - Public IPv4 (`1.1.1.1`) → **Shodan InternetDB**
   - CVE / GHSA / OSV IDs → **OSV.dev**
   - MD5 / SHA-256 hashes → **Abuse.ch MalwareBazaar**
   - GitHub repos (`owner/repo`) → **GitHub API** + 1-click **AppSec Scanner** audit
   - Web Search → Local **SearXNG** (Docker), optional **Tavily** / **Keenable**, plus **DuckDuckGo**, **Wikipedia**, and **Wikidata**.

---

## Focused Workspaces (`5` Modules)

### 01 · Detection Lab
Autonomous purple-team simulation: an attacker agent probes a sandboxed Flask target (`/t/*` — SQL Injection, Path Traversal, Brute Force) while a defender agent writes **Sigma YAML** detection rules scored against 200 benign access logs (`backend/corpus/benign.jsonl`).

### 02 · AppSec Scanner
- **Code Audit (SAST):** Multi-file static scanner with 17 patterns mapped to CWE IDs.
- **Dependencies (OSV.dev):** Scans `package.json`, `package-lock.json`, `requirements.txt`, `go.mod`, and `Cargo.toml`.
- **Live Probe (HTTP/TLS):** SSRF-guarded TLS, header, cookie, CORS, and exposed-path audit.
- **GitHub Audit:** Checks repo posture and `.github/workflows` CI risks.
- **Exports:** SARIF 2.1.0, CycloneDX 1.5 SBOM, OpenVEX, and Markdown Fix Brief.

### 03 · Forensics Lab
Parses `.log`, `.txt`, `.json`, `.jsonl`, `.csv`, `.reg`, `.xml`/EVTX, `.pcap`, and `.pcapng` with SHA-256/MD5 chain-of-custody hashing, 21 MITRE ATT&CK rules, anomaly scoring, live Shodan/MalwareBazaar IOCs, and evidence-cited Q&A.

### 04 · Traffic Analyzer
Accepts live captured browser traffic, SSRF-guarded URL crawls, or HAR/Nginx/JSON logs. Sanitizes secrets/tokens/emails, reconstructs stateful workflows (`SYNTRIX`), builds a Role × Resource permission matrix (`GHOSTTRACE`), and scores 5 trust-boundary hygiene checks.

### 05 · Security Copilot
Cross-module assistant (`/api/copilot/ask`) that reads findings from **AppSec Scanner**, **Forensics Lab**, **Traffic Analyzer**, **Detection Lab**, and the **Live Browser Header Audit** to prioritize fixes and explain risks in plain English (works offline out of the box, or enhanced with `ANTHROPIC_API_KEY` / `GEMINI_API_KEY`).

---

## Setup & Running with Docker Desktop + Electron

### 1. Start the Backend & Search Engine with Docker Desktop
1. Open **Docker Desktop** and wait until the Engine shows **Running**.
2. Optional: copy `.env.example` to `.env` if you want to add `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `TAVILY_API_KEY`, `KEENABLE_API_KEY`, or `ABUSEIPDB_API_KEY`.
3. Start the Docker stack:
   ```bash
   docker compose up -d --build
   ```
   - Backend API: `http://localhost:8080`
   - SearXNG Search: `http://localhost:8888`
   - Web UI (optional in browser): `http://localhost:3000`

### 2. Launch the Real Electron Desktop Browser
For fast everyday UI + browser development (if you want live hot-reload instead of the Docker `frontend` container, stop the `frontend` container with `docker compose stop frontend` and run `npm run dev` inside `frontend/`):
```bash
# Terminal 1 (if not using Docker frontend container)
cd frontend && npm install && npm run dev

# Terminal 2 — Launch RedLoop Desktop Browser
cd electron && npm install && npm start
```

### 3. Build Desktop Installers (`.dmg` / `.exe`)
```bash
cd electron
npm run dist:mac   # macOS .dmg installer in release/
npm run dist:win   # Windows .exe installer in release/
```

---

## Project Structure

```text
RedLoop/
├── docker-compose.yml       # SearXNG + FastAPI backend + Next.js frontend
├── Dockerfile               # Python 3.12 FastAPI backend image
├── searxng/settings.yml     # Local SearXNG configuration (JSON search enabled)
├── .env.example             # Optional API keys & server settings
├── electron/
│   ├── package.json         # Electron & electron-builder config
│   └── src/
│       ├── main.ts          # BaseWindow + WebContentsView + session.webRequest capture & header audit
│       └── preload.ts       # Secure IPC bridge (contextIsolation + sandbox)
├── backend/
│   ├── main.py              # FastAPI app & API routes
│   ├── copilot.py           # Cross-module Security Copilot (/api/copilot/ask)
│   ├── browser_search.py    # SearXNG, Tavily, Keenable, DDG, Wikipedia, Shodan, OSV, MalwareBazaar
│   ├── shield.py            # AppSec Scanner engine
│   ├── forensics.py         # Forensics Lab engine
│   ├── gold.py              # Traffic Analyzer engine
│   ├── orchestrator.py      # Detection Lab pipeline
│   └── ...
└── frontend/
    ├── Dockerfile           # Next.js container image
    ├── lib/
    │   ├── desktopBridge.ts # Typed Electron IPC bridge
    │   ├── findingsStore.ts # Cross-module findings & live traffic store
    │   └── useCampaign.ts   # Detection Lab SSE client
    └── components/
        ├── SecBrowserShell.tsx  # Lazy-loaded browser shell, tabs, omnibox & security HUD
        ├── HomeShowcase.tsx     # New Tab start page
        ├── SearchResultsView.tsx
        ├── LiveConsole.tsx      # 01 Detection Lab
        ├── RedShield.tsx        # 02 AppSec Scanner
        ├── RedEye.tsx           # 03 Forensics Lab
        ├── RedGold.tsx          # 04 Traffic Analyzer
        └── SecurityCopilot.tsx  # 05 Security Copilot
```

---

## Author & Disclaimer

Created by [@DHANANJAY-2006](https://github.com/DHANANJAY-2006). Detection Lab targets and corpora are synthetic/sandboxed; live scanning, traffic capture, and URL inspection tools are built strictly for authorized defensive security testing and educational use.
