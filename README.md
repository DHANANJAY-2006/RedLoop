# RedLoop Browser

**A Chromium-powered desktop web browser built for cybersecurity engineers, pentesters, and defenders.**

Browse the live web normally while inspecting security headers, blocking trackers, routing traffic through Tor or an intercepting proxy, capturing live HTTP flows, scanning code/URLs, investigating PCAPs & logs, and querying a cross-module Security Copilot — all in **one standalone desktop app** for **macOS** and **Windows**.

---

## Download & Install (macOS & Windows)

Download the latest standalone installer from **[GitHub Releases](https://github.com/DHANANJAY-2006/RedLoop/releases)**:

- **macOS (Apple Silicon):** `RedLoop-1.0.0-mac-arm64.dmg` — drag **RedLoop** to **Applications** and open.
- **Windows (64-bit):** `RedLoop-Setup-1.0.0-win-x64.exe` — run the installer and launch **RedLoop**.

> **Zero dependencies required:** Python, Node.js, Docker, and API keys are **not** needed. RedLoop bundles Chromium, the UI, and its security & search engine inside the app.

---

## Browser Features

- **Real Chromium Multi-Tab Engine (`BaseWindow` + `WebContentsView`):** Renders websites natively inside tabs with Back/Forward/Reload and built-in Chromium DevTools (`</>`).
- **Zero-Key Unlimited Web & Cyber Search:**
  - Enter any URL or domain (`example.com`, `owasp.org`) to open it directly in your tab.
  - Search the web freely with direct results, Wikipedia, official site cards, Stack Overflow, Hacker News, and GitHub.
  - Instant threat intel right from the address bar:
    - **IPv4 (`1.1.1.1`)** → Live Shodan InternetDB ports, hostnames & CVEs
    - **CVE / GHSA / OSV ID** → Live OSV.dev vulnerability advisory
    - **MD5 / SHA-256 Hash** → Live Abuse.ch MalwareBazaar check
    - **`owner/repo`** → GitHub metadata + 1-click CI/Dependency audit
- **Tracker & Telemetry Shield (`Shield`):** Blocks third-party trackers and analytics requests at the network layer with a live blocked counter.
- **One-Click Proxy & Tor Routing (`Direct` / `Tor :9050` / `Custom Proxy`):** Route browser traffic directly, via Tor SOCKS5 (`127.0.0.1:9050`), or through Burp Suite / OWASP ZAP (`127.0.0.1:8081`).
- **Live HTTP Header & Cookie Audit (`A`–`F`):** Click the grade badge in the address bar to inspect `HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, CORS, `Server` banner leakage, cookie flags (`HttpOnly`, `Secure`, `SameSite`), and clear site data in one click.
- **Live HTTP Traffic Capture (`REC`) → Traffic Analyzer:** Capture real HTTP requests/headers (sensitive tokens & cookies automatically redacted) while browsing and send them straight to Traffic Analyzer.
- **Isolated Sandbox Tabs (`+ ISO`):** Open ephemeral in-memory browser sessions with zero shared cookies, localStorage, or cache.

---

## Integrated Security Workspaces (`5` Lazy-Loaded Modules)

1. **Detection Lab:** Autonomous purple-team attack simulator & Sigma YAML rule verifier tested against 200 benign traffic records.
2. **AppSec Scanner:** Multi-file SAST code audit, OSV.dev dependency CVE scanner, live HTTP/TLS probe, GitHub Actions CI posture audit, and SARIF 2.1.0 / CycloneDX 1.5 / OpenVEX exports.
3. **Forensics Lab:** Ingests `.log`, `.json`, `.jsonl`, `.csv`, `.reg`, `.xml`/EVTX, `.pcap`, and `.pcapng` files with SHA-256 chain of custody, 21 MITRE ATT&CK rules, anomaly scoring, and Threat IOC enrichment.
4. **Traffic Analyzer:** Models live captured browser traffic, URL crawls, or HAR/Nginx logs into stateful workflows, Role × Resource permission matrices, and a 5-point trust-boundary scorecard.
5. **Security Copilot:** Cross-module assistant that reads findings from every active workspace and the live browser header audit to prioritize risks and explain fixes in plain English.

---

## Building from Source (Developers)

### Prerequisites
- **Node.js 20+** and **Python 3.12+**

```bash
# 1. Setup local Python engine
python3.12 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt

# 2. Build static browser UI
cd frontend && npm install && npm run build && cd ..

# 3. Launch RedLoop Desktop
cd electron && npm install && npm start
```

### Packaging Installers (`.dmg` / `.exe`)
Automated builds for macOS and Windows run via [`.github/workflows/release.yml`](.github/workflows/release.yml) whenever a version tag (`v1.0.0`) is pushed or triggered from **GitHub Actions → Run workflow**.

---

## Author & Disclaimer

Created by [@DHANANJAY-2006](https://github.com/DHANANJAY-2006). Detection Lab targets and corpora are synthetic/sandboxed; live scanning, traffic capture, and URL inspection features are built strictly for authorized defensive security testing and educational use.
