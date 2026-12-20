# Architecture

## Pipeline

`netrecon.py` runs phases in order. Each phase consumes the previous phase's output and writes into one shared `ScanReport`.

| # | Phase | Module | Engine |
|---|---|---|---|
| 0 | Target expansion | `utils/helpers.py` | `ipaddress` |
| 1 | Host discovery | `scanner/host_discovery.py` | `nmap -sn`, TCP 80/443 fallback |
| 2 | Port scan | `scanner/port_scanner.py` | `nmap -sS` (root) or `-sT`; open ports only |
| 3 | Service detection | `scanner/service_detector.py` | `nmap -sV` |
| 4 | OS fingerprinting | `scanner/os_fingerprint.py` | `nmap -O` (root) |
| 5 | Banner grabbing | `scanner/banner_grabber.py` | sockets, `requests` for HTTP |
| 6 | Risk analysis | `analyzer/risk_engine.py` | rules in `config.py` + banner patterns |
| 7-9 | Optional intel | `analyzer/cve_lookup.py` | NVD, ip-api.com, Shodan |
| 10 | Reports | `reports/reporter.py` | TXT, JSON, CSV, HTML, PDF |
| 11 | Dashboard | `dashboard/app.py` | Flask, reads the JSON report |

Hosts within a phase run in a `ThreadPoolExecutor`. A failure in one host is logged and does not stop the others.

## Data model

Each module returns dataclasses with `to_dict()`. `ScanReport` holds the lists and renders them. The JSON report keys are:

`meta`, `summary`, `hosts`, `port_results`, `services`, `os_results`, `banners`, `risk_summaries`, `cve_map`, `geoip_map`, `shodan_map`.

## Design choices

- **No database.** Scan output is a JSON file, so reports can be copied, diffed and archived.
- **Rules, not ML.** Risk scoring is a transparent lookup table so every finding can be explained.
- **Dashboard reads a file.** It does not scan. This keeps the attack surface small.
