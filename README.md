<div align="center">

# ðŸ” NetRecon

**Automated Network Reconnaissance & Port Analysis Tool**

One command takes a target from host discovery to a risk-ranked report.

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20WSL2-lightgrey)
![Tests](https://img.shields.io/badge/tests-pytest-blue)
![Use](https://img.shields.io/badge/use-authorised%20testing%20only-red)

<img src="docs/assets/dashboard-overview.jpg" alt="NetRecon dashboard overview" width="860">

<sub>Dashboard rendering a real scan of a local lab (127.0.0.1 with test services). See [Screenshots](#-screenshots).</sub>

</div>

> [!WARNING]
> **Authorised use only.** Scanning systems you do not own or have **written permission** to test is illegal in most jurisdictions. NetRecon is built for authorised security assessments, labs and education. You are solely responsible for how you use it. See [Legal & responsible use](#-legal--responsible-use).

---

## ðŸ“‘ Table of contents

[Why NetRecon](#-why-netrecon) Â· [Features](#-features) Â· [Screenshots](#-screenshots) Â· [Quick start](#-quick-start) Â· [Usage](#-usage) Â· [Architecture](#-architecture) Â· [Risk engine](#-risk-engine) Â· [Reports](#-reports) Â· [Configuration](#-configuration) Â· [Project structure](#-project-structure) Â· [Testing](#-testing--verification-status) Â· [Limitations](#-known-limitations) Â· [Roadmap](#-roadmap) Â· [Legal](#-legal--responsible-use) Â· [Troubleshooting](#-troubleshooting) Â· [Credits](#-credits)

---

## ðŸŽ¯ Why NetRecon

The first phase of a vulnerability assessment is repetitive: find live hosts, scan ports, identify services and OS, grab banners, decide what matters, and write it up. Doing that with separate tools means copying output between them by hand.

NetRecon chains those steps into one pipeline built on **nmap** and Python sockets, scores every exposed service with a rule-based engine, and writes the result as TXT, JSON, CSV, HTML and PDF reports, plus a small local dashboard.

It was built as a hands-on cybersecurity engineering project: multithreading, nmap automation, protocol-level banner probing, risk scoring and reporting.

## âœ¨ Features

| Capability | What it does | Status |
|---|---|---|
| **Host discovery** | nmap ping sweep, with a TCP 80/443 fallback when ICMP is blocked. Accepts a single IP, a comma-separated list, or CIDR. | âœ… Implemented |
| **Port scanning** | TCP SYN scan with root, TCP connect scan without. `quick` / `normal` / `full` presets or custom ranges. | âœ… Implemented |
| **Service enumeration** | Product, version, protocol and CPE via `nmap -sV`. | âœ… Implemented |
| **OS fingerprinting** | OS name, device type and confidence via `nmap -O` (root required). | âœ… Implemented |
| **Banner grabbing** | Protocol-aware probes: raw TCP, HTTP(S), FTP, SSH, SMTP, POP3, IMAP. | âœ… Implemented |
| **Risk engine** | 38 port rules plus 6 version/banner patterns â†’ Critical / High / Medium / Low / Info, each with a fix recommendation. | âœ… Implemented |
| **Reports** | TXT, JSON, CSV, HTML, PDF from a single scan. | âœ… Implemented |
| **Dashboard** | Local Flask UI (5 tabs, charts, JSON API) that loads a saved report. Works offline (Chart.js is bundled). | âœ… Implemented |
| **Multithreading** | `concurrent.futures` pools with per-task error isolation. | âœ… Implemented |
| **Logging** | Console + `logs/scan.log` (start/end, errors, statistics). | âœ… Implemented |
| **CVE lookup** | Keyword search against the NIST NVD API, with CVSS scores. | âš ï¸ Implemented, needs internet; not exercised in my test environment |
| **GeoIP** | Country / region / ISP via ip-api.com. | âš ï¸ Implemented, needs internet; not exercised in my test environment |
| **Shodan** | Host intelligence if `SHODAN_API_KEY` is set. | âš ï¸ Implemented, optional; not exercised in my test environment |

See [Known limitations](#-known-limitations) for what NetRecon does *not* do.

## ðŸ“¸ Screenshots

All screenshots are real captures of NetRecon scanning a **local lab** (`127.0.0.1` with a few test services such as a fake Telnet, FTP, SMTP, SSH banner and a Python HTTP server). They are not a scan of any third-party network.

| Dashboard: Risks | Dashboard: Ports |
|---|---|
| <img src="docs/assets/dashboard-risks.jpg" width="420"> | <img src="docs/assets/dashboard-ports.jpg" width="420"> |

| HTML report | Dashboard: Banners |
|---|---|
| <img src="docs/assets/html-report.jpg" width="420"> | <img src="docs/assets/dashboard-banners.jpg" width="420"> |

Sample outputs from that same scan are in [`docs/samples/`](docs/samples) (`.txt`, `.json`, `.csv`, `.html`, `.pdf`, plus the raw console output).

<details>
<summary><b>Console output from that scan</b> (click to expand)</summary>

```text
â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
  PHASE 0 â€” Target Expansion
â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
[*] Expanded to 1 IP address(es)

â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
  PHASE 1 â€” Host Discovery
â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
[âœ”] Found 1 live host(s) in 0.01s

â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
  Live Hosts
â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
â•­â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”€â”€â”€â•®
â”‚ IP Address   â”‚ Hostname   â”‚ MAC   â”‚ State   â”‚
â”œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¼â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¼â”€â”€â”€â”€â”€â”€â”€â”¼â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¤
â”‚ 127.0.0.1    â”‚ localhost  â”‚       â”‚ up      â”‚
â•°â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”´â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”´â”€â”€â”€â”€â”€â”€â”€â”´â”€â”€â”€â”€â”€â”€â”€â”€â”€â•¯

â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
  PHASE 2 â€” Port Scanning
â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
[*] Scanning ports: 21,22,23,25,80,8080
[âœ”] Port scan complete in 6.19s
[*] Total open ports discovered: 5

â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
  PHASE 3 â€” Service Enumeration
â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
[âœ”] Service enumeration complete in 6.21s

â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
  PHASE 4 â€” OS Fingerprinting
â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
[âœ”] OS fingerprinting complete in 11.26s
[*]   127.0.0.1 â†’ Linux 2.6.32 (97% confidence)

â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
  PHASE 5 â€” Banner Grabbing
â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
[âœ”] Banner grabbing complete â€” 4/5 banners captured in 0.30s

â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
  PHASE 6 â€” Risk Analysis
â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
[CRITICAL] 127.0.0.1:23 [Telnet] â€” Telnet (port 23) is exposed.
[HIGH    ] 127.0.0.1:21 [ftp] â€” ProFTPD up to 1.3.5 may allow unauthenticated file copy via mod_copy (CVE-2015-3
[MEDIUM  ] 127.0.0.1:25 [SMTP] â€” SMTP (port 25) is exposed. Detected version: Postfix smtpd. Banner: 220 mail.tes
[MEDIUM  ] 127.0.0.1:8080 [HTTP-Alt] â€” HTTP-Alt (port 8080) is exposed. Detected version: SimpleHTTPServer 0.6. Banner:
[INFO    ] 127.0.0.1:22 [SSH] â€” SSH (port 22) is exposed. Detected version: OpenSSH 8.9p1 Ubuntu 3ubuntu0.6. Ban
[âœ”] Risk analysis complete â€” C:1 H:1 M:2 L:0

â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
  PHASE 10 â€” Report Generation
â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
[âœ”]   [TXT] â†’ /tmp/final/netrecon_127.0.0.1_20261215_054427.txt
[âœ”]   [JSON] â†’ /tmp/final/netrecon_127.0.0.1_20261215_054427.json
[âœ”]   [CSV] â†’ /tmp/final/netrecon_127.0.0.1_20261215_054427.csv
[âœ”]   [HTML] â†’ /tmp/final/netrecon_127.0.0.1_20261215_054427.html
[âœ”]   [PDF] â†’ /tmp/final/netrecon_127.0.0.1_20261215_054427.pdf

â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
  SCAN COMPLETE
â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
[*] Target           : 127.0.0.1
[*] Duration         : 23.98s
[*] Live Hosts       : 1
[*] Open Ports       : 5
[*] Risk Findings    : 5
[*] Reports          : txt, json, csv, html, pdf
```
OS fingerprints are hints from nmap, not facts; loopback results are not meaningful.
</details>

## ðŸš€ Quick start

**Requirements:** Python 3.10+, the **nmap** binary, Linux or macOS (Windows via WSL2). Root/sudo is needed for SYN scans and OS detection; everything else works without it.

```bash
# 1. Get the code
git clone https://github.com/OFF-69/Netrecon.git
cd Netrecon

# 2. Install (checks Python + nmap, creates .venv, installs pinned dependencies)
sudo apt-get install -y nmap          # or: brew install nmap
bash scripts/setup.sh
source .venv/bin/activate

# 3. Scan something you are authorised to scan (a local lab VM, your own machine, ...)
sudo .venv/bin/python netrecon.py -t 127.0.0.1 --depth quick --output html
```

> [!IMPORTANT]
> Use `sudo .venv/bin/python â€¦`, **not** `sudo python â€¦`. After activating a virtualenv, plain `sudo python` resolves to the *system* Python, which doesn't have NetRecon's dependencies. Without sudo it still works, but falls back to connect scans and skips OS detection.

Reports are written to `reports/`. Open the `.html` file in a browser, or view the latest JSON report in the dashboard:

```bash
python dashboard/app.py          # http://127.0.0.1:5000
```

### Try it safely with a local lab

No lab? Start a few listeners on your own machine and scan `127.0.0.1`:

```bash
python3 -m http.server 8080 &                       # a web server
python3 -c "import socket,time; s=socket.socket(); s.setsockopt(1,2,1); s.bind(('127.0.0.1',2121)); s.listen(5)
while True:
    c,_=s.accept(); c.sendall(b'220 ProFTPD 1.3.5 Server ready.\r\n'); time.sleep(.3); c.close()" &
sudo .venv/bin/python netrecon.py -t 127.0.0.1 -p 2121,8080 --output html,json
```

## ðŸ§­ Usage

```text
python netrecon.py -t TARGET [options]
```

| Option | Default | Description |
|---|---|---|
| `-t, --target` | *(required)* | Single IP, comma-separated list, or CIDR (`192.168.1.0/24`). |
| `-p, --ports` | from `--depth` | Port spec: `80`, `1-1024`, `22,80,443,8000-8100`. Overrides `--depth`. |
| `--depth` | `normal` | `quick` (15 common ports), `normal` (1-1024), `full` (1-65535). |
| `--timeout SEC` | `5` | Per-connection timeout for discovery and banner probes. |
| `--host-timeout SEC` | `120` | Max time nmap may spend per host in each phase (port scan, `-sV`, `-O`). |
| `--threads N` | `100` | Thread-pool size. |
| `--output FORMATS` | `html` | Comma-separated: `txt,json,csv,html,pdf` or `all`. |
| `--output-dir DIR` | `reports/` | Where reports are written. |
| `--cve` / `--geoip` / `--shodan` | off | Optional enrichment (internet; Shodan also needs `SHODAN_API_KEY`). |
| `--dashboard` / `--dashboard-port` | off / `5000` | Launch the dashboard after the scan. |
| `--skip-discovery` `--skip-os` `--skip-banners` `--skip-risk` | off | Skip individual phases. |

### Examples

```bash
# Quick look at one host
sudo .venv/bin/python netrecon.py -t 192.168.56.10 --depth quick

# A lab subnet, every report format
sudo .venv/bin/python netrecon.py -t 192.168.56.0/24 --depth normal --output all --threads 50

# Specific ports only, with CVE lookup
sudo .venv/bin/python netrecon.py -t 192.168.56.10 -p 21,22,80,443,3306 --cve --output json,html

# Scan, then open the dashboard on the result
sudo .venv/bin/python netrecon.py -t 192.168.56.10 --output json --dashboard
```

More workflows and tips: [`docs/USAGE.md`](docs/USAGE.md).

## ðŸ—ï¸ Architecture

```mermaid
flowchart LR
    A[CLI<br/>netrecon.py] --> B[Target expansion<br/>IP / list / CIDR]
    B --> C[Host discovery<br/>nmap -sn + TCP fallback]
    C --> D[Port scan<br/>nmap SYN / connect]
    D --> E[Service detection<br/>nmap -sV]
    D --> F[OS fingerprint<br/>nmap -O]
    D --> G[Banner grabbing<br/>sockets / HTTP]
    E --> H[Risk engine<br/>rules + banner patterns]
    G --> H
    H -.optional.-> I[CVE Â· GeoIP Â· Shodan]
    H --> J[Report generator<br/>TXT Â· JSON Â· CSV Â· HTML Â· PDF]
    I -.-> J
    J --> K[Flask dashboard<br/>reads the JSON report]
```

Phases run in order; within a phase, hosts are processed in parallel with thread pools. Results are plain dictionaries serialised to flat files, so there is **no database**. Module-by-module detail and the JSON schema are in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## âš ï¸ Risk engine

For every open port the engine checks, in order:

1. **Banner / version patterns**: e.g. vsFTPd 2.3.4 (backdoor, CVE-2011-2523), ProFTPD â‰¤ 1.3.5 (mod_copy, CVE-2015-3306), very old OpenSSH / Apache / IIS / nginx.
2. **Port rules** in `config.py â†’ RISK_RULES`: 38 well-known risky services (Telnet, SMB, RDP, VNC, databases, Redis, Elasticsearch, â€¦).
3. A small set of **always-critical** ports.

| Level | Meaning | Examples |
|---|---|---|
| ðŸ”´ **CRITICAL** | Directly exploitable or should never be exposed | Telnet, SMB, RDP, MySQL, Redis, MongoDB |
| ðŸŸ  **HIGH** | Significant risk | FTP, SNMP, NFS, RPCbind |
| ðŸŸ¡ **MEDIUM** | Needs hardening | HTTP, SMTP, POP3, IMAP |
| ðŸ”µ **LOW** / âšª **INFO** | Low risk / informational | DNS, HTTPS, SSH |

Every finding carries a plain-language **recommendation**. To add a rule, add one line to `RISK_RULES`:

```python
9999: ("MyService", "HIGH", "Restrict to the management VLAN; require authentication."),
```

> The risk engine is a **triage heuristic**: it tells you *what to look at first*. A finding means "exposed and commonly dangerous", not "confirmed vulnerable". Always validate manually.

## ðŸ“„ Reports

| Format | Best for |
|---|---|
| `html` | Reading in a browser; self-contained, no external assets |
| `pdf` | Handing to a client or attaching to a ticket |
| `json` | Automation, and the input for the dashboard |
| `csv` | Spreadsheets (one row per finding) |
| `txt` | Terminals and quick diffs |

Each report contains the scan summary, live hosts, open ports, services, OS details, banners, risk findings with recommendations, and CVE / GeoIP / Shodan data when enabled.

## âš™ï¸ Configuration

Defaults live in [`config.py`](config.py): port presets, thread and timeout defaults, the risk rules, API endpoints, and dashboard host/port.

| Environment variable | Purpose |
|---|---|
| `SHODAN_API_KEY` | Enables `--shodan` |
| `NETRECON_SECRET` | Flask secret key for the dashboard |

The dashboard binds to **127.0.0.1** by default and has **no authentication**. If you bind it to another interface it prints a warning, because anyone who can reach it can read your scan results.

## ðŸ“ Project structure

```text
NetRecon/
â”œâ”€â”€ netrecon.py            # CLI entry point + pipeline orchestration
â”œâ”€â”€ config.py              # defaults, port presets, risk rules, API settings
â”œâ”€â”€ scanner/
â”‚   â”œâ”€â”€ host_discovery.py  # ping sweep + TCP fallback
â”‚   â”œâ”€â”€ port_scanner.py    # nmap SYN/connect scanning
â”‚   â”œâ”€â”€ service_detector.py# nmap -sV
â”‚   â”œâ”€â”€ os_fingerprint.py  # nmap -O
â”‚   â””â”€â”€ banner_grabber.py  # TCP / HTTP / FTP / SSH / SMTP / POP3 / IMAP
â”œâ”€â”€ analyzer/
â”‚   â”œâ”€â”€ risk_engine.py     # rule + pattern based severity scoring
â”‚   â””â”€â”€ cve_lookup.py      # NVD CVEs, GeoIP, Shodan
â”œâ”€â”€ reports/
â”‚   â””â”€â”€ reporter.py        # TXT / JSON / CSV / HTML / PDF generation
â”œâ”€â”€ dashboard/
â”‚   â”œâ”€â”€ app.py             # Flask app + JSON API
â”‚   â””â”€â”€ static/            # bundled Chart.js (works offline)
â”œâ”€â”€ utils/helpers.py       # target parsing, logging, console output
â”œâ”€â”€ tests/                 # pytest unit and localhost integration suite
â”œâ”€â”€ docs/                  # architecture, usage, sample outputs, screenshots
â”œâ”€â”€ scripts/setup.sh       # one-shot installer
â””â”€â”€ .github/workflows/     # CI (pytest on Python 3.10 - 3.12)
```

## ðŸ§ª Testing & verification status

```bash
pip install -r requirements-dev.txt
pytest -q
```

**What the suite covers**

- Target parsing, IPv4/CIDR scope limits, port-range validation and CLI argument handling.
- Risk rules, banner probes against local sockets, all five report formats and dashboard routes.
- Optional localhost integration checks using the installed Nmap binary; these are skipped when Nmap is unavailable.

Run the commands above in a clean virtual environment to verify the current checkout. CI runs the suite on Python 3.10â€“3.12 with Nmap installed. Results from a previous development environment are not a substitute for running the tests on your own system.

**Not covered by automated tests**

- Scans of real multi-host networks and large CIDR ranges.
- `--cve`, `--geoip`, and `--shodan` against live third-party APIs.
- Accuracy, detection-rate, and performance benchmarks.

## ðŸš§ Known limitations

- **IPv4 and TCP only.** No IPv6, no UDP scanning.
- **Only open ports are reported.** nmap runs with `--open`, so closed/filtered ports are not listed.
- **Large CIDR ranges are limited.** A single invocation accepts up to 4,096 expanded IPv4 hosts; split larger authorised scopes into smaller scans. Host discovery starts one Nmap process per IP.
- **Service enumeration is a separate phase.** Nmap version detection runs once, after open ports have been identified.
- **CVE lookup is keyword-based**, so results can be noisy or irrelevant; confirm every match yourself.
- **The dashboard is a viewer for a saved report**, not a live scan monitor. It has no authentication and uses Flask's development server. Keep it on localhost.
- **OS detection needs root.** Without it NetRecon warns and skips OS results.
- **Windows support is not part of the CI matrix.** The setup helper targets POSIX shells; use WSL2 for a predictable Windows workflow.

## ðŸ—ºï¸ Roadmap

Ideas, not promises:

- [ ] Live scan progress in the dashboard
- [ ] Report closed/filtered ports and add UDP scanning
- [ ] Match CVEs by verified CPE data and version ranges instead of keyword-only lookup
- [ ] Dashboard authentication
- [ ] Diff two scans to show what changed
- [ ] More tests (mocked NVD / GeoIP / Shodan responses)

## âš–ï¸ Legal & responsible use

NetRecon actively probes the targets you give it. Before every scan:

- âœ… You own the target **or** have **written authorisation** that names the scope (IPs, ports, time window).
- âœ… You have told whoever monitors that network.
- âœ… You keep the logs and reports as a record.

Unauthorised scanning can violate computer-misuse laws (for example the CFAA in the US, the Computer Misuse Act in the UK, the IT Act in India) and can lead to civil and criminal liability. "Educational purposes" is not authorisation. The authors accept no liability for misuse. See [`SECURITY.md`](SECURITY.md).

## ðŸ› ï¸ Troubleshooting

| Symptom | Fix |
|---|---|
| `nmap: command not found` | `sudo apt-get install nmap` / `brew install nmap` |
| `ModuleNotFoundError` when using sudo | Use `sudo .venv/bin/python â€¦` (sudo ignores your active virtualenv) |
| OS detection skipped | Run as root; `-O` needs raw sockets |
| `Address already in use` (dashboard) | `python dashboard/app.py --port 8080` |
| Scan finds fewer ports than expected | Raise `--host-timeout`; check a firewall isn't dropping probes |
| Slow scan on a /24 or larger | Lower `--depth`, reduce the range, add `--skip-os` |
| CVE / GeoIP errors | These need internet; check connectivity (NVD is rate-limited) |

Logs are in `logs/scan.log`.

## ðŸ™ Credits

[nmap](https://nmap.org) Â· [python-nmap](https://xael.org/pages/python-nmap-en.html) Â· [Flask](https://flask.palletsprojects.com) Â· [ReportLab](https://www.reportlab.com) Â· [Chart.js](https://www.chartjs.org) (MIT, bundled in `dashboard/static/`) Â· [NIST NVD](https://nvd.nist.gov) Â· [ip-api.com](https://ip-api.com) Â· [Shodan](https://www.shodan.io)

## ðŸ“œ License

[MIT](LICENSE) Â© 2026 Keval

---

<div align="center">
<sub>Built as a cybersecurity engineering project Â· <b>Only scan what you are allowed to scan.</b></sub>
</div>

## License

NetRecon is licensed under the MIT License.

Copyright (c) 2026 Keval Nilesh.

See the [LICENSE](LICENSE) file for the complete license terms.

Third-party dependencies and bundled components remain subject to their respective licenses and notices.
