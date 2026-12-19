# Security policy

## Intended use

NetRecon is for authorised security assessments, labs and education. Do not use it against systems without written permission.

## Security considerations in this project

- **Dashboard is unauthenticated.** It binds to `127.0.0.1` by default. A warning is printed if you bind elsewhere. Do not expose it, and do not put it behind a public reverse proxy without adding authentication.
- **Flask development server.** Not hardened for production.
- **Scan output is sensitive.** Reports list open ports, versions and banners. Store them securely and delete them at the end of an engagement.
- **Third-party lookups leak targets.** `--geoip`, `--cve` and `--shodan` send IPs or service names to external services.
- **Input validation.** Targets are parsed with `ipaddress`; ports are range-checked. Target strings are passed to nmap as arguments, not through a shell.
- **Secrets.** API keys come from environment variables only. Never commit `.env`.
- **Banner handling.** Banners are decoded with `errors="replace"` and control characters are stripped before display or report output.
- **Report injection.** HTML output is not escaped in every template path. Treat HTML reports from untrusted targets with care, and do not open them with scripts enabled on a sensitive machine.

## Reporting a vulnerability

Open a private security advisory on GitHub (Security tab → Report a vulnerability). Please do not file public issues for security bugs.
