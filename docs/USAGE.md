# NetRecon usage guide

Only run NetRecon against targets you are authorised to test.

## Typical workflow

1. **Confirm scope** in writing (IPs, ports, time window).
2. **Dry-run on localhost** to learn the output: `python netrecon.py -t 127.0.0.1 --depth quick`.
3. **Scan the scope** with the smallest depth that answers your question.
4. **Triage** the Critical/High findings first, then validate each one manually.
5. **Archive** the HTML/PDF report and the log file with the engagement record.

## Depth presets

| Depth | Ports | When to use |
|---|---|---|
| `quick` | 15 common service ports | Fast exposure check, large ranges |
| `normal` | 1-1024 | Default for a host or small subnet |
| `full` | 1-65535 | Single hosts only; slow |

`-p` overrides `--depth`.

## Privileges

| Feature | Needs root? |
|---|---|
| Port scan | No (falls back to TCP connect) |
| SYN scan | Yes |
| OS fingerprinting | Yes (warning printed otherwise) |
| Banner grabbing, risk analysis, reports | No |

Use `sudo .venv/bin/python netrecon.py ...` so sudo uses the project's virtualenv.

## Timeouts and speed

- `--timeout` (default 5 s) covers each TCP connection and banner probe.
- `--host-timeout` (default 120 s) caps nmap's work per host and phase. Values below ~60 s can cause version detection to return nothing on slow hosts.
- `--threads` controls parallel hosts. Start at 20-50 on shared networks.

## Enrichment

- `--cve`: queries NIST NVD by product+version keyword. NVD is rate-limited; NetRecon waits 1 s between calls. Results are keyword matches, so check each one.
- `--geoip`: calls ip-api.com for each live IP. Sends the IP address to a third party; do not use on sensitive scopes.
- `--shodan`: needs `SHODAN_API_KEY`. Same third-party caveat.

## Dashboard

```bash
python dashboard/app.py                        # latest JSON in reports/
python dashboard/app.py --report reports/X.json --port 8080
```

The dashboard binds to 127.0.0.1 and has no login. Do not expose it to a network.

## Logs

`logs/scan.log` records start/end times, per-phase statistics and errors. It is excluded from git by default.
