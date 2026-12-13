# RedLoop

**Cybersecurity-Native Desktop Browser & Defense Suite.**

RedLoop is a standalone **Chromium-powered macOS/desktop browser** built on **Electron (`BaseWindow` + `WebContentsView`)**, **TypeScript + Next.js static UI (`app://redloop/`)**, and a **Python 3.12 + FastAPI** security engine — with optional **Docker Desktop** support for unlimited private **SearXNG** web search.

---

## Architecture

- **Desktop Browser Engine (`electron/`, TypeScript):** Uses Electron `BaseWindow` + `WebContentsView` to render live websites natively inside RedLoop tabs, serves the UI directly over `app://redloop/` (no `localhost` web server), and automatically falls back to the local Python engine if Docker is off.
- **Browser UI & Workspaces (`frontend/`, TypeScript + React 19):** Compiled to static assets (`frontend/out/`) with lazy-loaded workspace engines (`next/dynamic`).
- **Security & Search Engine (`backend/`, Python 3.12 + FastAPI):** Powers scanning, forensics, traffic boundary modeling, search, and Security Copilot.
- **Docker Stack (`docker-compose.yml`, optional):** Runs `searxng` (unlimited private search) and `backend` in isolated containers.

---

## Browser-Native Cybersecurity Features

1. **Real Chromium Multi-Tab Engine (`BaseWindow` + `WebContentsView`):** Opens websites natively inside RedLoop tabs alongside security workspaces, with Back/Forward/Reload and Chromium DevTools (`</>`).
2. **Tracker & Telemetry Shield (`Shield`):** Blocks third-party ad/tracker/analytics requests at the Chromium `session.webRequest` layer with a live blocked counter.
3. **One-Click Proxy & Tor Routing (`Direct` / `Tor :9050` / `Custom Proxy`):** Route browser traffic directly, through Tor SOCKS5 (`127.0.0.1:9050`), or through a custom intercepting proxy like Burp/ZAP (`127.0.0.1:8081`).
4. **Live HTTP Traffic Capture (`REC`) → Traffic Analyzer:** Captures live HTTP requests/headers (sensitive tokens/cookies redacted) and pipes them straight into **Traffic Analyzer** with one click.
5. **Live Page Header & Cookie Audit (`A`–`F`):** Inspects response headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, CORS, `Server` banner) and cookie flags (`HttpOnly`, `Secure`, `SameSite`) with 1-click **Clear Site Data**.
6. **Isolated Ephemeral Sandbox Tabs (`+ ISO`):** Launches an in-memory Chromium session partition with zero shared cookies, localStorage, or cache.

---

## Focused Workspaces (`5` Modules)

1. **Detection Lab:** Autonomous purple-team attack & Sigma YAML detection simulator against a sandboxed Flask target.
2. **AppSec Scanner:** Multi-file SAST code audit, OSV.dev dependency CVEs, HTTP/TLS live probe, GitHub CI posture audit, and SARIF/CycloneDX/OpenVEX exports.
3. **Forensics Lab:** LOG/JSON/CSV/REG/XML/EVTX/PCAP/PCAPNG parser with SHA-256 chain of custody, 21 MITRE ATT&CK rules, anomaly radar, Shodan/MalwareBazaar IOCs, and evidence Q&A.
4. **Traffic Analyzer:** Live browser traffic capture, URL crawler, secret sanitizer, workflow reconstruction, Role × Resource permission matrix, and trust-boundary scorecard.
5. **Security Copilot:** Cross-module assistant reading findings from all active workspaces + live browser audits and explaining fixes in plain English.

---

## How to Open, Close & Update RedLoop

- **Open RedLoop:** Open **Spotlight (`Cmd + Space`)** → type **RedLoop** → press **Enter** (or click `/Applications/RedLoop.app`).
  - **Without Docker:** Works completely standalone (RedLoop auto-starts the local Python engine on boot and stops it when you quit).
  - **With Docker Desktop running:** Automatically connects to Docker `backend` + **SearXNG** for unlimited private web search.
- **Close RedLoop:** Quit the **RedLoop** app (`Cmd + Q`).
- **Docker Commands (optional, when using SearXNG):**
  ```bash
  docker compose up -d --build   # start/update searxng + backend
  docker compose down            # stop Docker containers
  ```
- **Reinstall Mac App Shortcut (if moved):**
  ```bash
  bash scripts/install-mac-launcher.sh
  ```

---

## Author & Disclaimer

Created by [@DHANANJAY-2006](https://github.com/DHANANJAY-2006). Detection Lab targets and corpora are synthetic/sandboxed; live scanning, traffic capture, and URL inspection tools are built strictly for authorized defensive security testing and educational use.
