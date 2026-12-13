# RedLoop

**Cybersecurity-Native Desktop Browser & Defense Suite.**

RedLoop is a standalone **Chromium-powered desktop browser** built with **Electron (`BaseWindow` + `WebContentsView`)**, **TypeScript + Next.js static UI (`app://redloop/`)**, and an embedded **Python 3.12 + FastAPI** security & search engine — **zero Docker, zero API keys, and zero credit limits required.**

---

## Architecture

- **Desktop Browser Engine (`electron/`, TypeScript):** Uses Electron `BaseWindow` + `WebContentsView` to render live websites natively inside RedLoop tabs, serves the UI directly from disk via `app://redloop/`, and automatically manages the local Python engine on startup/quit.
- **Browser UI & Workspaces (`frontend/`, TypeScript + React 19):** Compiled to static assets (`frontend/out/`) with lazy-loaded workspace engines (`next/dynamic`).
- **Security & Search Engine (`backend/`, Python 3.12 + FastAPI):** Powers unlimited zero-key web search, scanning, forensics, traffic boundary modeling, and Security Copilot.

---

## Browser-Native Cybersecurity Features

1. **Real Chromium Multi-Tab Engine (`BaseWindow` + `WebContentsView`):** Opens websites natively inside RedLoop tabs alongside security workspaces, with Back/Forward/Reload and Chromium DevTools (`</>`).
2. **Unlimited Zero-Key Web & Cyber Search (`/api/search`):**
   - Direct URLs / bare domains (`amazon.in`, `owasp.org`) open directly in the browser tab.
   - General web search combines direct public web results, Wikipedia, Wikidata official websites, Stack Overflow, Hacker News, and GitHub — **100% free, zero Docker, zero API keys.**
   - Threat Intel lookups: IPv4 (`1.1.1.1`) → **Shodan InternetDB**, CVE/GHSA → **OSV.dev**, MD5/SHA-256 → **MalwareBazaar**, `owner/repo` → **GitHub**.
3. **Tracker & Telemetry Shield (`Shield`):** Blocks third-party ad/tracker/analytics requests at the Chromium `session.webRequest` layer with a live blocked counter.
4. **One-Click Proxy & Tor Routing (`Direct` / `Tor :9050` / `Custom Proxy`):** Route browser traffic directly, through Tor SOCKS5 (`127.0.0.1:9050`), or through a custom intercepting proxy like Burp/ZAP (`127.0.0.1:8081`).
5. **Live HTTP Traffic Capture (`REC`) → Traffic Analyzer:** Captures live HTTP requests/headers (sensitive tokens/cookies redacted) and pipes them straight into **Traffic Analyzer** with one click.
6. **Live Page Header & Cookie Audit (`A`–`F`):** Inspects response headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, CORS, `Server` banner) and cookie flags (`HttpOnly`, `Secure`, `SameSite`) with 1-click **Clear Site Data**.
7. **Isolated Ephemeral Sandbox Tabs (`+ ISO`):** Launches an in-memory Chromium session partition with zero shared cookies, localStorage, or cache.

---

## Focused Workspaces (`5` Modules)

1. **Detection Lab:** Autonomous purple-team attack & Sigma YAML detection simulator against a sandboxed Flask target.
2. **AppSec Scanner:** Multi-file SAST code audit, OSV.dev dependency CVEs, HTTP/TLS live probe, GitHub CI posture audit, and SARIF/CycloneDX/OpenVEX exports.
3. **Forensics Lab:** LOG/JSON/CSV/REG/XML/EVTX/PCAP/PCAPNG parser with SHA-256 chain of custody, 21 MITRE ATT&CK rules, anomaly radar, Shodan/MalwareBazaar IOCs, and evidence Q&A.
4. **Traffic Analyzer:** Live browser traffic capture, URL crawler, secret sanitizer, workflow reconstruction, Role × Resource permission matrix, and trust-boundary scorecard.
5. **Security Copilot:** Cross-module assistant reading findings from all active workspaces + live browser audits and explaining fixes in plain English.

---

## Usage & Packaging

- **Open RedLoop (macOS):** Click **RedLoop** in **Applications** or your **Dock** (`/Applications/RedLoop.app`).
- **Close RedLoop:** Press **`Cmd + Q`**. The embedded Python engine stops automatically.
- **Reinstall Mac App Shortcut (if moved):**
  ```bash
  bash scripts/install-mac-launcher.sh
  ```
- **Build Installers for GitHub Releases (`.dmg` / `.exe`):**
  ```bash
  cd electron && npm run dist:mac
  ```

---

## Author & Disclaimer

Created by [@DHANANJAY-2006](https://github.com/DHANANJAY-2006). Detection Lab targets and corpora are synthetic/sandboxed; live scanning, traffic capture, and URL inspection tools are built strictly for authorized defensive security testing and educational use.
