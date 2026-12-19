<div align="center">

# 🔍 NetRecon

**Automated Network Reconnaissance & Port Analysis Tool**

One command takes a target from host discovery to a risk-ranked report.

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20WSL2-lightgrey)
![Tests](https://img.shields.io/badge/tests-55%20passing-brightgreen)
![Use](https://img.shields.io/badge/use-authorised%20testing%20only-red)

<img src="docs/assets/dashboard-overview.png" alt="NetRecon dashboard overview" width="860">

<sub>Dashboard rendering a real scan of a local lab (127.0.0.1 with test services). See [Screenshots](#-screenshots).</sub>

</div>

> [!WARNING]
> **Authorised use only.** Scanning systems you do not own or have **written permission** to test is illegal in most jurisdictions. NetRecon is built for authorised security assessments, labs and education. You are solely responsible for how you use it. See [Legal & responsible use](#-legal--responsible-use).

---

## 📑 Table of contents

[Why NetRecon](#-why-netrecon) · [Features](#-features) · [Screenshots](#-screenshots) · [Quick start](#-quick-start) · [Usage](#-usage) · [Architecture](#-architecture) · [Risk engine](#-risk-engine) · [Reports](#-reports) · [Configuration](#-configuration) · [Project structure](#-project-structure) · [Testing](#-testing--verification-status) · [Limitations](#-known-limitations) · [Roadmap](#-roadmap) · [Legal](#-legal--responsible-use) · [Troubleshooting](#-troubleshooting) · [Credits](#-credits)

---

## 🎯 Why NetRecon

The first phase of a vulnerability assessment is repetitive: find live hosts, scan ports, identify services and OS, grab banners, decide what matters, and write it up. Doing that with separate tools means copying output between them by hand.

NetRecon chains those steps into one pipeline built on **nmap** and Python sockets, scores every exposed service with a rule-based engine, and writes the result as TXT, JSON, CSV, HTML and PDF reports, plus a small local dashboard.

It was built as a hands-on cybersecurity engineering project: multithreading, nmap automation, protocol-level banner probing, risk scoring and reporting.

## ✨ Features

| Capability | What it does | Status |
|---|---|---|
| **Host discovery** | nmap ping sweep, with a TCP 80/443 fallback when ICMP is blocked. Accepts a single IP, a comma-separated list, or CIDR. | ✅ Implemented |
| **Port scanning** | TCP SYN scan with root, TCP connect scan without. `quick` / `normal` / `full` presets or custom ranges. | ✅ Implemented |
| **Service enumeration** | Product, version, protocol and CPE via `nmap -sV`. | ✅ Implemented |
| **OS fingerprinting** | OS name, device type and confidence via `nmap -O` (root required). | ✅ Implemented |
| **Banner grabbing** | Protocol-aware probes: raw TCP, HTTP(S), FTP, SSH, SMTP, POP3, IMAP. | ✅ Implemented |
| **Risk engine** | 38 port rules plus 6 version/banner patterns → Critical / High / Medium / Low / Info, each with a fix recommendation. | ✅ Implemented |
| **Reports** | TXT, JSON, CSV, HTML, PDF from a single scan. | ✅ Implemented |
| **Dashboard** | Local Flask UI (5 tabs, charts, JSON API) that loads a saved report. Works offline (Chart.js is bundled). | ✅ Implemented |
| **Multithreading** | `concurrent.futures` pools with per-task error isolation. | ✅ Implemented |
| **Logging** | Console + `logs/scan.log` (start/end, errors, statistics). | ✅ Implemented |
| **CVE lookup** | Keyword search against the NIST NVD API, with CVSS scores. | ⚠️ Implemented, needs internet; not exercised in my test environment |
| **GeoIP** | Country / region / ISP via ip-api.com. | ⚠️ Implemented, needs internet; not exercised in my test environment |
| **Shodan** | Host intelligence if `SHODAN_API_KEY` is set. | ⚠️ Implemented, optional; not exercised in my test environment |

See [Known limitations](#-known-limitations) for what NetRecon does *not* do.

## 📸 Screenshots

All screenshots are real captures of NetRecon scanning a **local lab** (`127.0.0.1` with a few test services such as a fake Telnet, FTP, SMTP, SSH banner and a Python HTTP server). They are not a scan of any third-party network.

| Dashboard: Risks | Dashboard: Ports |
|---|---|
| <img src="docs/assets/dashboard-risks.png" width="420"> | <img src="docs/assets/dashboard-ports.png" width="420"> |

| HTML report | Dashboard: Banners |
|---|---|
| <img src="docs/assets/html-report.png" width="420"> | <img src="docs/assets/dashboard-banners.png" width="420"> |

Sample outputs from that same scan are in [`docs/samples/`](docs/samples) (`.txt`, `.json`, `.csv`, `.html`, `.pdf`, plus the raw console output).

<details>
<summary><b>Console output from that scan</b> (click to expand)</summary>

```text
────────────────────────────────────────────────────────────
  PHASE 0 — Target Expansion
────────────────────────────────────────────────────────────
[*] Expanded to 1 IP address(es)

────────────────────────────────────────────────────────────
  PHASE 1 — Host Discovery
────────────────────────────────────────────────────────────
[✔] Found 1 live host(s) in 0.01s

────────────────────────────────────────────────────────────
  Live Hosts
────────────────────────────────────────────────────────────
╭──────────────┬────────────┬───────┬─────────╮
│ IP Address   │ Hostname   │ MAC   │ State   │
├──────────────┼────────────┼───────┼─────────┤
│ 127.0.0.1    │ localhost  │       │ up      │
╰──────────────┴────────────┴───────┴─────────╯

────────────────────────────────────────────────────────────
  PHASE 2 — Port Scanning
────────────────────────────────────────────────────────────
[*] Scanning ports: 21,22,23,25,80,8080
[✔] Port scan complete in 6.19s
[*] Total open ports discovered: 5

────────────────────────────────────────────────────────────
  PHASE 3 — Service Enumeration
────────────────────────────────────────────────────────────
[✔] Service enumeration complete in 6.21s

────────────────────────────────────────────────────────────
  PHASE 4 — OS Fingerprinting
────────────────────────────────────────────────────────────
[✔] OS fingerprinting complete in 11.26s
[*]   127.0.0.1 → Linux 2.6.32 (97% confidence)

────────────────────────────────────────────────────────────
  PHASE 5 — Banner Grabbing
────────────────────────────────────────────────────────────
[✔] Banner grabbing complete — 4/5 banners captured in 0.30s

────────────────────────────────────────────────────────────
  PHASE 6 — Risk Analysis
────────────────────────────────────────────────────────────
[CRITICAL] 127.0.0.1:23 [Telnet] — Telnet (port 23) is exposed.
[HIGH    ] 127.0.0.1:21 [ftp] — ProFTPD up to 1.3.5 may allow unauthenticated file copy via mod_copy (CVE-2015-3
[MEDIUM  ] 127.0.0.1:25 [SMTP] — SMTP (port 25) is exposed. Detected version: Postfix smtpd. Banner: 220 mail.tes
[MEDIUM  ] 127.0.0.1:8080 [HTTP-Alt] — HTTP-Alt (port 8080) is exposed. Detected version: SimpleHTTPServer 0.6. Banner:
[INFO    ] 127.0.0.1:22 [SSH] — SSH (port 22) is exposed. Detected version: OpenSSH 8.9p1 Ubuntu 3ubuntu0.6. Ban
[✔] Risk analysis complete — C:1 H:1 M:2 L:0

────────────────────────────────────────────────────────────
  PHASE 10 — Report Generation
────────────────────────────────────────────────────────────
[✔]   [TXT] → /tmp/final/netrecon_127.0.0.1_20261215_054427.txt
[✔]   [JSON] → /tmp/final/netrecon_127.0.0.1_20261215_054427.json
[✔]   [CSV] → /tmp/final/netrecon_127.0.0.1_20261215_054427.csv
[✔]   [HTML] → /tmp/final/netrecon_127.0.0.1_20261215_054427.html
[✔]   [PDF] → /tmp/final/netrecon_127.0.0.1_20261215_054427.pdf

────────────────────────────────────────────────────────────
  SCAN COMPLETE
────────────────────────────────────────────────────────────
[*] Target           : 127.0.0.1
[*] Duration         : 23.98s
[*] Live Hosts       : 1
[*] Open Ports       : 5
[*] Risk Findings    : 5
[*] Reports          : txt, json, csv, html, pdf
```
OS fingerprints are hints from nmap, not facts; loopback results are not meaningful.
</details>

## 🚀 Quick start

**Requirements:** Python 3.10+, the **nmap** binary, Linux or macOS (Windows via WSL2). Root/sudo is needed for SYN scans and OS detection; everything else works without it.

```bash
# 1. Get the code
git clone https://github.com/<your-username>/NetRecon.git
cd NetRecon

# 2. Install (checks Python + nmap, creates .venv, installs pinned dependencies)
sudo apt-get install -y nmap          # or: brew install nmap
bash scripts/setup.sh
source .venv/bin/activate

# 3. Scan something you are authorised to scan (a local lab VM, your own machine, ...)
sudo .venv/bin/python netrecon.py -t 127.0.0.1 --depth quick --output html
```

> [!IMPORTANT]
> Use `sudo .venv/bin/python …`, **not** `sudo python …`. After activating a virtualenv, plain `sudo python` resolves to the *system* Python, which doesn't have NetRecon's dependencies. Without sudo it still works, but falls back to connect scans and skips OS detection.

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

## 🧭 Usage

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

## 🏗️ Architecture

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
    H -.optional.-> I[CVE · GeoIP · Shodan]
    H --> J[Report generator<br/>TXT · JSON · CSV · HTML · PDF]
    I -.-> J
    J --> K[Flask dashboard<br/>reads the JSON report]
```

Phases run in order; within a phase, hosts are processed in parallel with thread pools. Results are plain dictionaries serialised to flat files, so there is **no database**. Module-by-module detail and the JSON schema are in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## ⚠️ Risk engine

For every open port the engine checks, in order:

1. **Banner / version patterns**: e.g. vsFTPd 2.3.4 (backdoor, CVE-2011-2523), ProFTPD ≤ 1.3.5 (mod_copy, CVE-2015-3306), very old OpenSSH / Apache / IIS / nginx.
2. **Port rules** in `config.py → RISK_RULES`: 38 well-known risky services (Telnet, SMB, RDP, VNC, databases, Redis, Elasticsearch, …).
3. A small set of **always-critical** ports.

| Level | Meaning | Examples |
|---|---|---|
| 🔴 **CRITICAL** | Directly exploitable or should never be exposed | Telnet, SMB, RDP, MySQL, Redis, MongoDB |
| 🟠 **HIGH** | Significant risk | FTP, SNMP, NFS, RPCbind |
| 🟡 **MEDIUM** | Needs hardening | HTTP, SMTP, POP3, IMAP |
| 🔵 **LOW** / ⚪ **INFO** | Low risk / informational | DNS, HTTPS, SSH |

Every finding carries a plain-language **recommendation**. To add a rule, add one line to `RISK_RULES`:

```python
9999: ("MyService", "HIGH", "Restrict to the management VLAN; require authentication."),
```

> The risk engine is a **triage heuristic**: it tells you *what to look at first*. A finding means "exposed and commonly dangerous", not "confirmed vulnerable". Always validate manually.

## 📄 Reports

| Format | Best for |
|---|---|
| `html` | Reading in a browser; self-contained, no external assets |
| `pdf` | Handing to a client or attaching to a ticket |
| `json` | Automation, and the input for the dashboard |
| `csv` | Spreadsheets (one row per finding) |
| `txt` | Terminals and quick diffs |

Each report contains the scan summary, live hosts, open ports, services, OS details, banners, risk findings with recommendations, and CVE / GeoIP / Shodan data when enabled.

## ⚙️ Configuration

Defaults live in [`config.py`](config.py): port presets, thread and timeout defaults, the risk rules, API endpoints, and dashboard host/port.

| Environment variable | Purpose |
|---|---|
| `SHODAN_API_KEY` | Enables `--shodan` |
| `NETRECON_SECRET` | Flask secret key for the dashboard |

The dashboard binds to **127.0.0.1** by default and has **no authentication**. If you bind it to another interface it prints a warning, because anyone who can reach it can read your scan results.

## 📁 Project structure

```text
NetRecon/
├── netrecon.py            # CLI entry point + pipeline orchestration
├── config.py              # defaults, port presets, risk rules, API settings
├── scanner/
│   ├── host_discovery.py  # ping sweep + TCP fallback
│   ├── port_scanner.py    # nmap SYN/connect scanning
│   ├── service_detector.py# nmap -sV
│   ├── os_fingerprint.py  # nmap -O
│   └── banner_grabber.py  # TCP / HTTP / FTP / SSH / SMTP / POP3 / IMAP
├── analyzer/
│   ├── risk_engine.py     # rule + pattern based severity scoring
│   └── cve_lookup.py      # NVD CVEs, GeoIP, Shodan
├── reports/
│   └── reporter.py        # TXT / JSON / CSV / HTML / PDF generation
├── dashboard/
│   ├── app.py             # Flask app + JSON API
│   └── static/            # bundled Chart.js (works offline)
├── utils/helpers.py       # target parsing, logging, console output
├── tests/                 # pytest suite (55 tests)
├── docs/                  # architecture, usage, sample outputs, screenshots
├── scripts/setup.sh       # one-shot installer
└── .github/workflows/     # CI (pytest on Python 3.10 - 3.12)
```

## 🧪 Testing & verification status

```bash
pip install -r requirements-dev.txt
pytest -q
```

**What has been verified**

- ✅ 55 automated tests pass (Python 3.12.3, nmap 7.94, Linux): target parsing, risk rules, banner probes against local sockets, all five report formats, dashboard routes, CLI parsing, and real nmap host-discovery / port-scan integration against `127.0.0.1`.
- ✅ A full end-to-end scan of a local lab (5 services) as **root** and as an **unprivileged user**, producing all five report formats.
- ✅ A clean virtualenv install from the pinned `requirements.txt`.

**What has *not* been verified yet**

- ❌ Scans of real multi-host networks / large CIDR ranges.
- ❌ `--cve`, `--geoip`, `--shodan` against the live APIs.
- ❌ macOS, and Python 3.10 / 3.11 (the CI matrix covers 3.10 - 3.12 once pushed).
- ❌ No accuracy, detection-rate or performance benchmarks are claimed. The only timing I measured: a 5-port local lab scan with OS detection took ~24 s, most of it nmap's `-sV` and `-O`.

## 🚧 Known limitations

- **IPv4 and TCP only.** No IPv6, no UDP scanning.
- **Only open ports are reported.** nmap runs with `--open`, so closed/filtered ports are not listed.
- **Large CIDR ranges are slow.** Host discovery starts one nmap process per IP; split big ranges into smaller scans.
- **Version detection runs twice** (once in the port scan, once in the service phase), which wastes time.
- **CVE lookup is keyword-based**, so results can be noisy or irrelevant; confirm every match yourself.
- **The dashboard is a viewer for a saved report**, not a live scan monitor. It has no authentication and uses Flask's development server. Keep it on localhost.
- **OS detection needs root.** Without it NetRecon warns and skips OS results.
- **Not for Windows natively** (uses POSIX privilege checks). Use WSL2.

## 🗺️ Roadmap

Ideas, not promises:

- [ ] Live scan progress in the dashboard
- [ ] Report closed/filtered ports and add UDP scanning
- [ ] Run version detection once; match CVEs by CPE instead of keywords
- [ ] Dashboard authentication
- [ ] Diff two scans to show what changed
- [ ] More tests (mocked NVD / GeoIP / Shodan responses)

## ⚖️ Legal & responsible use

NetRecon actively probes the targets you give it. Before every scan:

- ✅ You own the target **or** have **written authorisation** that names the scope (IPs, ports, time window).
- ✅ You have told whoever monitors that network.
- ✅ You keep the logs and reports as a record.

Unauthorised scanning can violate computer-misuse laws (for example the CFAA in the US, the Computer Misuse Act in the UK, the IT Act in India) and can lead to civil and criminal liability. "Educational purposes" is not authorisation. The authors accept no liability for misuse. See [`SECURITY.md`](SECURITY.md).

## 🛠️ Troubleshooting

| Symptom | Fix |
|---|---|
| `nmap: command not found` | `sudo apt-get install nmap` / `brew install nmap` |
| `ModuleNotFoundError` when using sudo | Use `sudo .venv/bin/python …` (sudo ignores your active virtualenv) |
| OS detection skipped | Run as root; `-O` needs raw sockets |
| `Address already in use` (dashboard) | `python dashboard/app.py --port 8080` |
| Scan finds fewer ports than expected | Raise `--host-timeout`; check a firewall isn't dropping probes |
| Slow scan on a /24 or larger | Lower `--depth`, reduce the range, add `--skip-os` |
| CVE / GeoIP errors | These need internet; check connectivity (NVD is rate-limited) |

Logs are in `logs/scan.log`.

## 🙏 Credits

[nmap](https://nmap.org) · [python-nmap](https://xael.org/pages/python-nmap-en.html) · [Flask](https://flask.palletsprojects.com) · [ReportLab](https://www.reportlab.com) · [Chart.js](https://www.chartjs.org) (MIT, bundled in `dashboard/static/`) · [NIST NVD](https://nvd.nist.gov) · [ip-api.com](https://ip-api.com) · [Shodan](https://www.shodan.io)

## 📜 License

[MIT](LICENSE) © 2026 Keval

---

<div align="center">
<sub>Built as a cybersecurity engineering project · <b>Only scan what you are allowed to scan.</b></sub>
</div>
