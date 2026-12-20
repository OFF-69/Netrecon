# Security policy

## Intended use

NetRecon is for authorised security assessments, labs and education. Do not use it against systems without written permission.

## Security considerations in this project

- **Dashboard is unauthenticated.** It binds to `127.0.0.1` by default and serves same-origin APIs without wildcard CORS. A warning is printed if you bind elsewhere. Do not expose it, and do not put it behind a public reverse proxy without adding authentication.
- **Flask development server.** Not hardened for production.
- **Scan output is sensitive.** Reports list open ports, versions and banners. Store them securely and delete them at the end of an engagement.
- **Third-party lookups leak targets.** `--geoip`, `--cve` and `--shodan` send IPs or service names to external services.
- **Input validation.** Targets are parsed as IPv4 and CIDR scopes are capped at 4,096 hosts. Port specifications accept only numeric ports and ascending ranges. Target strings are passed to Nmap through python-nmap, not through a shell.
- **Secrets.** API keys come from environment variables only. Never commit `.env`.
- **Banner handling.** Banners are decoded with `errors="replace"`, capped, and have control characters stripped. HTTP probes do not follow redirects, preventing a target response from silently expanding scan scope. HTTPS banner probes do not verify certificates.
- **Report injection.** HTML report values are escaped before output and CSV cells beginning with spreadsheet formula characters are prefixed to reduce formula-injection risk. Review reports before sharing them.

## Reporting a vulnerability

Open a private security advisory on GitHub (Security tab → Report a vulnerability). Please do not file public issues for security bugs.
