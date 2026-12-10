# NetRecon

**NetRecon v2.0.0** is a Python-based network reconnaissance and port-analysis tool for authorised security assessments and controlled lab environments.

It combines Nmap-backed host discovery, TCP port scanning, service enumeration and OS fingerprinting with banner collection, rule-based risk findings, optional external intelligence lookups, and multi-format scan reports.

> **Authorisation required:** Only scan systems and networks that you own or are explicitly authorised to assess. Define scope and obtain written approval before scanning. See [Legal and responsible use](#legal-and-responsible-use).

## Overview

Network assessments often require several separate steps: identifying reachable hosts, finding exposed TCP ports, identifying services, reviewing banners, and documenting findings. NetRecon brings those steps into one command-line workflow and can optionally present the resulting JSON report in a local Flask dashboard.

NetRecon is an assessment aid, not a substitute for a full vulnerability scanner, manual validation, or a professional security review. Its risk engine uses predefined port rules and banner-pattern checks; a port finding is not proof that a service is exploitable.

## Features

- **Host discovery:** Nmap ping scans with TCP connection fallback; IPv4 address, comma-separated target, and CIDR input.
- **TCP port scanning:** Quick, normal, full, and custom port selections. Uses SYN scanning when run with sufficient privileges and TCP connect scanning otherwise.
- **Service enumeration:** Nmap version detection, service/product metadata, and CPE data when Nmap provides it.
- **OS fingerprinting:** Nmap OS detection. Results depend on target responses and usually require elevated privileges.
- **Banner collection:** Protocol-aware TCP banner probes and HTTP metadata collection for supported services.
- **Risk analysis:** Built-in port-to-risk rules and a small set of banner-pattern checks, with severity labels and remediation suggestions.
- **CVE lookup (optional):** NVD API keyword searches based on detected product/version strings. Results require manual verification against the actual product, version, configuration, and platform.
- **GeoIP lookup (optional):** External IP metadata lookup through ip-api.com.
- **Shodan lookup (optional):** Host intelligence through the Shodan API when `SHODAN_API_KEY` is configured.
- **Report generation:** TXT, JSON, CSV, HTML, and PDF output.
- **Local dashboard:** Flask UI and JSON endpoints backed by a generated JSON report.
- **Concurrent scanning:** Thread pools are used for host discovery, port scanning, and banner collection.

## Technology stack

Python 3.10+, Nmap, `python-nmap`, Requests, Flask, ReportLab, tabulate, colorama, and the optional Shodan Python client.

## Architecture

```text
Target input
    |
    v
Target expansion (IPv4 / CIDR)
    |
    v
Host discovery (Nmap ping scan + TCP fallback)
    |
    v
TCP port scanning (Nmap)
    |
    v
Service enumeration (Nmap -sV)
    |
    +--> OS fingerprinting (Nmap -O)
    +--> Banner collection
    +--> Rule-based risk analysis
    +--> Optional NVD / GeoIP / Shodan lookups
    |
    v
TXT / JSON / CSV / HTML / PDF reports
    |
    v
Optional local Flask dashboard (JSON report)
```

## Repository structure

```text
NetRecon/
├── README.md
├── 00_START_HERE.md
├── DEPLOYMENT_GUIDE.md
├── LOCALHOST_SETUP.md
├── QUICKSTART.md
├── setup.sh
├── requirements.txt
├── .env.example
├── .gitignore
├── config.py
├── netrecon.py
├── scanner/
├── analyzer/
├── reports/
├── dashboard/
├── utils/
└── logs/
```

The dashboard currently embeds its page template in `dashboard/app.py`; the `templates/` and `static/` directories are retained as extension points. Runtime logs and generated reports are ignored by Git because they can contain internal network details.

## Installation

### Requirements

- Python 3.10 or newer.
- Nmap installed on the operating system (the Python binding does not install the Nmap binary).
- Linux or macOS. Windows users should use WSL2 or a supported Linux virtual machine.
- Internet access only for installing dependencies and using optional external lookups.

### Automated setup

```bash
git clone https://github.com/OFF-69/Netrecon.git
cd Netrecon
chmod +x setup.sh
./setup.sh
source venv/bin/activate
```

The installer checks the operating system and Python version, installs Nmap when a supported package manager is available, creates a virtual environment, installs `requirements.txt`, and checks the CLI version. Review the script before running it on a managed system.

### Manual setup

```bash
python3 -m venv venv
source venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
nmap --version
python netrecon.py --version
```

## Usage

Use only an authorised target. The following private-address examples are illustrative; replace them with systems inside your approved scope.

```bash
python netrecon.py --help
sudo "$(command -v python)" netrecon.py -t 192.168.1.10 --depth quick
sudo "$(command -v python)" netrecon.py -t 192.168.1.0/24 --depth normal --threads 50 --output json,html
sudo "$(command -v python)" netrecon.py -t 192.168.1.10 -p 22,80,443,8080 --output all
sudo "$(command -v python)" netrecon.py -t 192.168.1.10 --skip-os --skip-banners --skip-risk
```

### Scan depth and output

| Option | Meaning |
|---|---|
| `--depth quick` | A predefined set of commonly used TCP ports. |
| `--depth normal` | TCP ports 1–1024. |
| `--depth full` | TCP ports 1–65535; this can take substantially longer. |
| `-p 22,80,443` | Custom comma-separated ports/ranges; overrides the depth preset. |
| `--output txt,json,csv,html,pdf` | One or more report formats. |
| `--output all` | Generate all five supported formats. |

Run `python netrecon.py --help` for the authoritative CLI options. Scan duration and results depend on target availability, network conditions, privileges, and selected options.

## Dashboard

The integrated dashboard reads the JSON report produced by the scan. When `--dashboard` is supplied without JSON in the selected output formats, NetRecon adds JSON output automatically.

```bash
sudo "$(command -v python)" netrecon.py -t 192.168.1.10 --depth quick --output html --dashboard --dashboard-port 5000
```

Open `http://127.0.0.1:5000` in a browser. To open an existing report independently:

```bash
python dashboard/app.py --report reports/your-scan-report.json --port 5000
```

The dashboard exposes read-only report endpoints such as `/api/summary`, `/api/hosts`, `/api/risks`, and `/api/ports`, plus a local report-reload endpoint. **The dashboard has no authentication or role-based access control.** It binds to `127.0.0.1` by default; do not bind it to a public or untrusted network.

## Optional integrations

### Shodan

```bash
export SHODAN_API_KEY="your_shodan_api_key"
python netrecon.py -t 192.168.1.10 --shodan --output json
```

When using `sudo`, preserve only the required variable where supported. `.env.example` documents supported variables but is not loaded automatically by the application. Do not commit `.env` or real API keys.

### NVD and GeoIP

`--cve` enables NVD keyword lookup for detected product/version strings. `--geoip` sends target IP addresses to ip-api.com for location and network-operator metadata. Check the relevant third-party service terms and your organisation's data-handling requirements before enabling these options. The current GeoIP endpoint uses HTTP, not HTTPS; avoid using it where that transport is unsuitable.

## Reports and sensitive data

Reports can contain target addresses, hostnames, MAC addresses, open ports, service versions, banners, geolocation details, and security findings. Store them as assessment data, restrict access, and remove them from shared locations when no longer required. The `.gitignore` excludes generated report files and runtime logs by default.

HTML report fields derived from scan results are escaped before being embedded. Still, review reports before sharing them outside the assessment team.

## Security considerations

- Obtain explicit written authorisation and document the permitted targets, methods, timing, and rate limits.
- Start with a narrow scope and conservative thread counts. Large or full-port scans can generate substantial traffic.
- SYN and OS-detection operations may require elevated privileges. Use the minimum privileges required for the task.
- The rule-based risk engine is heuristic. Validate every result; an exposed port alone does not prove a vulnerability.
- External CVE, GeoIP, and Shodan lookups disclose product or IP information to third-party services.
- HTTPS banner collection disables certificate verification for compatibility with self-signed lab endpoints. It sends no credentials, but it is not suitable for validating TLS trust or for use across untrusted networks.
- Keep API credentials in environment variables. Never hardcode or commit credentials.
- The dashboard has no authentication. Keep it on loopback unless you add and independently validate suitable access controls.
- Review generated reports before distributing them; reports can contain sensitive information.

## Legal and responsible use

NetRecon is intended for systems and networks you own, security assessments covered by explicit written authorisation, and isolated educational labs or CTF environments where scanning is permitted.

Do not use NetRecon for unauthorised reconnaissance, disruption, bypassing access controls, or activity that violates law, contracts, or organisational policy. The operator is responsible for verifying permission and scope before every scan. This project is provided without a warranty; no legal opinion is offered here.

## Screenshots

No screenshots are included in the supplied package. Add genuine screenshots of the CLI output, a sanitised sample report, and the local dashboard after capturing them from a working installation. Remove target identifiers and secrets before committing screenshots.

## Known limitations

- IPv4 targets only in the current target expansion helper.
- TCP scanning only; UDP scanning is not implemented.
- Nmap must be installed separately.
- OS fingerprinting and SYN scans may require elevated privileges and may not return useful results on every host.
- Risk findings are rule-based heuristics, not validated exploitability assessments.
- CVE keyword results can be imprecise and require manual product/version matching.
- GeoIP data is approximate and the current ip-api.com endpoint is unencrypted HTTP.
- HTTPS banner probes do not validate target certificates; do not send credentials and use only on trusted authorised networks. HTTP banner probes do not follow redirects.
- The dashboard is intended for local viewing and has no authentication.
- No automated test suite is included in this package yet.

## Future improvements

- Add automated unit and integration tests with mocked scanner and API responses.
- Add IPv6 and optional UDP scanning with explicit scope controls.
- Improve CVE matching using verified CPE data and version-range evaluation.
- Add configurable dashboard authentication and access controls before supporting remote binding.
- Add signed release artifacts and a documented software licence.
- Add sanitised screenshots and sample reports for portfolio review.

## Licence

No `LICENSE` file was included in the supplied project package. Until a licence is added by the project owner, reuse and redistribution permissions are not specified. Do not assume the project is MIT-licensed.
