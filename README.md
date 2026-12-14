# RedLoop Browser

**A Chromium-powered desktop web browser built for cybersecurity engineers, pentesters, and defenders.**

Browse the live web normally while inspecting security headers, blocking trackers, routing traffic through Tor or an intercepting proxy, capturing live HTTP flows, scanning code/URLs, investigating PCAPs & logs, and querying a cross-module Security Copilot — all in **one standalone desktop app** for **macOS** and **Windows**.

---

## Download & Install (macOS & Windows)

Download the standalone installer from **[GitHub Releases](https://github.com/DHANANJAY-2006/RedLoop/releases)**.

> **No Python, Node.js, Docker, or terminal commands needed.** Just download the installer and double-click it.

### macOS (Apple Silicon)
1. Download **`RedLoop-1.0.0-mac-arm64.dmg`** (~118 MB).
2. Open the `.dmg` and drag **RedLoop** into **Applications**.
3. On first launch, if macOS Gatekeeper warns about an unidentified developer, run once in Terminal:
   ```bash
   xattr -cr /Applications/RedLoop.app
   ```
   Then open **RedLoop** normally.

### Windows (64-bit)
1. Download **`RedLoop-Setup-1.0.0-win-x64.exe`** (~98 MB — make sure the downloaded file size is ~98 MB, not `0 KB`).
2. Double-click the `.exe` installer directly (do **not** run `python` or `pip` commands).
3. If Windows SmartScreen appears, click **More info → Run anyway**.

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

## Integrated Security Workspaces (`6` Lazy-Loaded Modules)

1. **Detection Lab:** Autonomous purple-team attack simulator & Sigma YAML rule verifier tested against 200 benign traffic records.
2. **AppSec Scanner:** Multi-file SAST code audit, OSV.dev dependency CVE scanner, live HTTP/TLS probe, GitHub Actions CI posture audit, and SARIF 2.1.0 / CycloneDX 1.5 / OpenVEX exports.
3. **Forensics Lab:** Ingests `.log`, `.json`, `.jsonl`, `.csv`, `.reg`, `.xml`/EVTX, `.pcap`, and `.pcapng` files with SHA-256 chain of custody, 21 MITRE ATT&CK rules, anomaly scoring, and Threat IOC enrichment.
4. **Traffic Analyzer:** Models live captured browser traffic, URL crawls, or HAR/Nginx logs into stateful workflows, Role × Resource permission matrices, and a 5-point trust-boundary scorecard.
5. **Web Proxy & Inspector Suite (`11` Modules):**
   - **Dashboard:** Live telemetry overview, captured request metrics, passive findings summary, and engine event log.
   - **Target (Site Map & Scope):** Domain allowlist scope rules, host-to-endpoint tree, extracted query parameters, per-host passive findings, and 1-click handoff to AppSec Scanner or Traffic Analyzer.
   - **Proxy (Intercept · HTTP History · WebSockets · Match & Replace):** Pause/edit/forward/drop live browser page & API requests, search/filter captured HTTP transactions, log `ws://`/`wss://` WebSocket handshakes, and apply live request/response header or URL rewrite rules.
   - **Passive Audit:** Automatic non-intrusive security header hygiene (`HSTS`, `CSP`, `X-Frame-Options`, `nosniff`, `Referrer-Policy`, CORS, cookie flags), banner exposure, JS/response secret & source-map detection, plus Markdown report export.
   - **Repeater:** Multi-tab HTTP/HTTPS request composer with `<` / `>` history, **Import cURL / Copy as cURL**, query parameter preview, follow-redirects toggle, and `Pretty JSON` / `Raw` / `Headers` / sandboxed `HTML Preview` / `Audit Notes` views.
   - **Decoder & Comparer:** Chained `Base64`, `URL`, `HTML`, `Hex`, `Binary`, `\uXXXX`, `JWT`, `JSON Pretty`, `SHA-1`/`SHA-256`/`SHA-512` encoder/decoder + **Line**, **Word/Token**, and **Hex/Bytes** payload Comparer.
   - **Sequencer, Logger, Organizer & Rules:** Token Shannon entropy & serial-correlation analyzer (with history harvester), unified CSV/JSONL event & traffic logger, bookmarked findings Organizer with notes/tags/Markdown export, and declarative custom passive regex rules.
6. **Security Copilot:** Cross-module assistant that reads findings from every active workspace and the live browser header audit to prioritize risks and explain fixes in plain English.

---

## Developers

Want to run or build from source? See [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Author & Disclaimer

Created by [@DHANANJAY-2006](https://github.com/DHANANJAY-2006). Detection Lab targets and corpora are synthetic/sandboxed; live scanning, traffic capture, and URL inspection features are built strictly for authorized defensive security testing and educational use.
