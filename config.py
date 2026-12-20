"""
config.py — NetRecon Central Configuration
============================================
All runtime defaults, constants, API keys, and behavioral
toggles live here. Modify this file to tune the framework
without touching business logic.

Author  : NetRecon Framework
License : MIT (for authorized use only)
"""

import os

# ---------------------------------------------------------------------------
# Application Identity
# ---------------------------------------------------------------------------
APP_NAME    = "NetRecon"
APP_VERSION = "2.0.0"
APP_AUTHOR  = "NetRecon Security Framework"
APP_BANNER  = r"""
 _   _      _   ____
| \ | | ___| |_|  _ \ ___  ___ ___  _ __
|  \| |/ _ \ __| |_) / _ \/ __/ _ \| '_ \
| |\  |  __/ |_|  _ <  __/ (_| (_) | | | |
|_| \_|\___|\__|_| \_\___|\___\___/|_| |_|

  Automated Network Reconnaissance & Port Analysis Tool
  Version {version} | For Authorized Security Assessments Only
  ⚠  WARNING: Unauthorized use is illegal and unethical.
""".format(version=APP_VERSION)

# ---------------------------------------------------------------------------
# Directory Paths
# ---------------------------------------------------------------------------
BASE_DIR       = os.path.dirname(os.path.abspath(__file__))
REPORTS_DIR    = os.path.join(BASE_DIR, "reports")
LOGS_DIR       = os.path.join(BASE_DIR, "logs")
LOG_FILE       = os.path.join(LOGS_DIR, "scan.log")

# Auto-create dirs at import time (safe, idempotent)
for _d in (REPORTS_DIR, LOGS_DIR):
    os.makedirs(_d, exist_ok=True)

# ---------------------------------------------------------------------------
# Scanning Defaults
# ---------------------------------------------------------------------------
DEFAULT_TIMEOUT      = 5          # seconds per TCP connect / banner probe
DEFAULT_HOST_TIMEOUT = 120        # seconds nmap may spend on ONE host per phase (-sV needs time)
DEFAULT_THREADS      = 100        # concurrent thread pool size
MAX_THREADS           = 256        # prevent accidental local resource exhaustion
MAX_TARGETS           = 4096       # cap CIDR expansion before any network activity
DEFAULT_DEPTH        = "normal"   # quick | normal | full
DEFAULT_OUTPUT       = "html"     # txt | json | csv | html | pdf | all

# Port range presets
PORT_PRESETS = {
    "quick"  : "22,23,25,53,80,110,135,139,143,443,445,3306,3389,5900,8080",
    "normal" : "1-1024",
    "full"   : "1-65535",
}

# Default nmap timing template (T0-T5)
NMAP_TIMING = "T4"

# ---------------------------------------------------------------------------
# Banner Grabbing
# ---------------------------------------------------------------------------
BANNER_TIMEOUT   = 3   # seconds
BANNER_RECV_SIZE = 1024

# HTTP banner grabbing user-agent
HTTP_USER_AGENT  = (
    "Mozilla/5.0 (compatible; NetRecon/2.0; Security Scanner)"
)

# ---------------------------------------------------------------------------
# Risk Engine — Port-to-Risk Mapping
# ---------------------------------------------------------------------------
# Each entry: port -> (service_label, risk_level, recommendation)
# Risk levels: CRITICAL | HIGH | MEDIUM | LOW | INFO
RISK_RULES = {
    21:    ("FTP",            "HIGH",     "Disable FTP; use SFTP/SCP. Ensure anonymous login is disabled."),
    22:    ("SSH",            "INFO",     "Verify SSH version is current; disable root login; use key-based auth."),
    23:    ("Telnet",         "CRITICAL", "Disable Telnet immediately; replace with SSH."),
    25:    ("SMTP",           "MEDIUM",   "Restrict SMTP relay; enable TLS; disable open relay."),
    53:    ("DNS",            "LOW",      "Enable DNSSEC; restrict zone transfers."),
    69:    ("TFTP",           "HIGH",     "Disable TFTP unless required; it has no authentication."),
    80:    ("HTTP",           "MEDIUM",   "Force HTTPS redirect; implement HSTS."),
    110:   ("POP3",           "MEDIUM",   "Use POP3S (port 995); disable plaintext."),
    111:   ("RPCBind",        "HIGH",     "Block port 111 at firewall; disable RPC if unused."),
    135:   ("MS-RPC",         "HIGH",     "Block 135 at perimeter; restrict DCOM."),
    137:   ("NetBIOS-NS",     "HIGH",     "Disable NetBIOS; block 137/138/139 at firewall."),
    138:   ("NetBIOS-DGM",    "HIGH",     "Disable NetBIOS; block 137/138/139 at firewall."),
    139:   ("NetBIOS-SSN",    "HIGH",     "Disable SMBv1; block at perimeter."),
    143:   ("IMAP",           "MEDIUM",   "Use IMAPS (993); disable plaintext IMAP."),
    161:   ("SNMP",           "HIGH",     "Use SNMPv3; change default community strings; restrict to mgmt VLAN."),
    443:   ("HTTPS",          "INFO",     "Verify TLS version ≥1.2; check certificate validity."),
    445:   ("SMB",            "CRITICAL", "Block SMB at perimeter; disable SMBv1; patch MS17-010 (EternalBlue)."),
    512:   ("RSH",            "CRITICAL", "Disable rsh/rlogin; replace with SSH."),
    513:   ("Rlogin",         "CRITICAL", "Disable rlogin; replace with SSH."),
    514:   ("Syslog/RSH",     "HIGH",     "Disable rsh; ensure syslog is not externally accessible."),
    1433:  ("MSSQL",          "CRITICAL", "Restrict MSSQL to app subnet; enforce strong auth; audit logins."),
    1521:  ("Oracle DB",      "CRITICAL", "Restrict Oracle DB to app subnet; disable default accounts."),
    2049:  ("NFS",            "HIGH",     "Restrict NFS exports; use Kerberos auth; block externally."),
    2121:  ("FTP-Alt",        "HIGH",     "Verify this is authorized; apply same controls as port 21."),
    3306:  ("MySQL",          "CRITICAL", "Block MySQL from public internet; enforce strong credentials."),
    3389:  ("RDP",            "CRITICAL", "Restrict RDP with NLA; use VPN gateway; enable MFA."),
    4444:  ("Metasploit",     "CRITICAL", "Potential backdoor/C2 — investigate immediately."),
    5432:  ("PostgreSQL",     "CRITICAL", "Restrict PostgreSQL to app subnet; enforce strong credentials."),
    5900:  ("VNC",            "CRITICAL", "Disable VNC or enforce VPN + MFA; VNC has known auth bypasses."),
    5985:  ("WinRM-HTTP",     "HIGH",     "Restrict WinRM to mgmt VLAN; use HTTPS variant (5986)."),
    5986:  ("WinRM-HTTPS",    "MEDIUM",   "Restrict WinRM to mgmt VLAN; enforce certificate auth."),
    6379:  ("Redis",          "CRITICAL", "Bind Redis to localhost; enforce auth; never expose to internet."),
    8080:  ("HTTP-Alt",       "MEDIUM",   "Check for dev services exposed; enforce HTTPS."),
    8443:  ("HTTPS-Alt",      "LOW",      "Verify TLS configuration; check certificate validity."),
    8888:  ("Jupyter/Dev",    "HIGH",     "Jupyter notebooks often have RCE risk; restrict access."),
    9200:  ("Elasticsearch",  "CRITICAL", "Bind to localhost; enable X-Pack security; never expose publicly."),
    27017: ("MongoDB",        "CRITICAL", "Enable MongoDB auth; bind to localhost; never expose publicly."),
    11211: ("Memcached",      "HIGH",     "Bind to localhost; Memcached has no auth — DDoS amplification risk."),
}

# Ports considered universally critical when exposed externally
ALWAYS_CRITICAL_PORTS = {23, 512, 513, 4444}

# ---------------------------------------------------------------------------
# GeoIP Configuration
# ---------------------------------------------------------------------------
# Free API (no key needed)
GEOIP_API_URL = "http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,as,query"
GEOIP_TIMEOUT = 5

# ---------------------------------------------------------------------------
# CVE Lookup Configuration
# ---------------------------------------------------------------------------
# NIST NVD public API (free, no key required for basic use)
NVD_API_URL       = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_TIMEOUT       = 10
CVE_MAX_RESULTS   = 5      # top N CVEs to display per service
CVE_MIN_CVSS      = 0.0    # filter: only show CVEs with CVSS >= this value

# ---------------------------------------------------------------------------
# Shodan Integration
# ---------------------------------------------------------------------------
SHODAN_API_KEY = os.getenv("SHODAN_API_KEY", "")   # set via env var
SHODAN_ENABLED = bool(SHODAN_API_KEY)

# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------
REPORT_TIMESTAMP_FORMAT = "%Y%m%d_%H%M%S"
REPORT_DISPLAY_FORMAT   = "%Y-%m-%d %H:%M:%S"
HTML_REPORT_THEME_COLOR = "#1a73e8"   # primary blue
PDF_FONT_FAMILY         = "Helvetica"

# ---------------------------------------------------------------------------
# Flask Dashboard
# ---------------------------------------------------------------------------
FLASK_HOST       = "127.0.0.1"   # localhost only; change deliberately
FLASK_PORT       = 5000
FLASK_DEBUG      = False
FLASK_SECRET_KEY = os.getenv("NETRECON_SECRET", "netrecon-dev-secret-change-in-prod")

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
LOG_LEVEL  = "DEBUG"   # DEBUG | INFO | WARNING | ERROR | CRITICAL
LOG_FORMAT = "[%(asctime)s] [%(levelname)-8s] [%(name)s] %(message)s"
LOG_DATE   = "%Y-%m-%d %H:%M:%S"
