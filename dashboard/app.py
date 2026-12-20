"""
dashboard/app.py — Flask Backend for NetRecon Dashboard
=========================================================
RESTful API backend providing scan data in structured JSON format.
Supports multi-report management, real-time updates, and WebSocket
integration for live scan streaming.

Run independently:
    python dashboard/app.py --report reports/netrecon_*.json --port 5000

Or integrated with netrecon.py via --dashboard flag.

Architecture:
    - RESTful JSON API for all data retrieval
    - In-memory caching of scan reports
    - same-origin JSON API for local report viewing
    - Database-ready structure for future persistence
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import sys
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from flask import Flask, jsonify, render_template_string

# Allow running as standalone script
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import (
    APP_NAME,
    APP_VERSION,
    FLASK_DEBUG,
    FLASK_HOST,
    FLASK_PORT,
    FLASK_SECRET_KEY,
    REPORTS_DIR,
)
from utils.helpers import setup_logger

logger = setup_logger(__name__)

app = Flask(__name__)
app.secret_key = FLASK_SECRET_KEY
# The dashboard is a same-origin local viewer; wildcard CORS would let any
# website read scan data from a user's localhost dashboard.
_report_data: Dict[str, Any] = {}

# ---------------------------------------------------------------------------
# Enhanced Data Store
# ---------------------------------------------------------------------------

class ReportStore:
    """In-memory store for multiple scan reports with query capabilities."""

    def __init__(self) -> None:
        self.reports: Dict[str, Dict[str, Any]] = {}
        self.current: Optional[str] = None

    def load(self, path: str) -> str:
        """Load a JSON report; return its ID."""
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        report_id = data["meta"]["target"] + "_" + data["meta"]["start_time"].replace(" ", "_").replace(":", "-")
        self.reports[report_id] = data
        self.current = report_id
        logger.info(f"Loaded report: {report_id}")
        return report_id

    def get_current(self) -> Optional[Dict[str, Any]]:
        """Get the currently active report."""
        if not self.current or self.current not in self.reports:
            return None
        return self.reports[self.current]

    def set_current(self, report_id: str) -> bool:
        """Switch to a different report."""
        if report_id in self.reports:
            self.current = report_id
            return True
        return False

    def list_all(self) -> List[Dict]:
        """List all loaded reports with metadata."""
        return [
            {
                "id": rid,
                "target": r["meta"]["target"],
                "timestamp": r["meta"]["start_time"],
                "live_hosts": r["summary"]["live_hosts"],
                "open_ports": r["summary"]["total_ports"],
                "findings": r["summary"]["total_findings"],
            }
            for rid, r in self.reports.items()
        ]


_store = ReportStore()


def load_report(path: str) -> None:
    """
    Load a JSON scan report into the dashboard's in-memory store.

    Args:
        path: Path to a NetRecon JSON report file.
    """
    global _report_data
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Report file not found: {path}")
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or not isinstance(data.get("meta"), dict) or not isinstance(data.get("summary"), dict):
        raise ValueError("The selected JSON file is not a valid NetRecon report.")
    _report_data = data


# ---------------------------------------------------------------------------
# HTML Template (single-file embedded to avoid template directory dep)
# ---------------------------------------------------------------------------

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"/>
  <meta name="viewport" content="width=device-width,initial-scale=1"/>
  <title>NetRecon Dashboard</title>
  <script src="/static/chart.umd.js"></script>
  <style>
    *{box-sizing:border-box;margin:0;padding:0}
    body{font-family:'Segoe UI',Arial,sans-serif;background:#0f0f1a;color:#e0e0e0}
    header{background:#1a1a2e;padding:18px 32px;display:flex;align-items:center;
           justify-content:space-between;border-bottom:2px solid #1a73e8}
    header h1{font-size:1.4em;color:#fff}
    header .badge{background:#1a73e8;color:#fff;padding:4px 12px;border-radius:20px;
                  font-size:0.8em}
    nav{background:#16213e;display:flex;gap:0;border-bottom:1px solid #1a73e8}
    nav a{padding:12px 24px;color:#aaa;text-decoration:none;font-size:0.9em;
          border-bottom:3px solid transparent;transition:.2s}
    nav a:hover,nav a.active{color:#1a73e8;border-bottom-color:#1a73e8}
    main{padding:28px 32px}
    .cards{display:flex;gap:16px;flex-wrap:wrap;margin-bottom:28px}
    .card{background:#1a1a2e;border-radius:10px;padding:20px 24px;flex:1;
          min-width:140px;border:1px solid #232340}
    .card-val{font-size:2.4em;font-weight:700}
    .card-lbl{font-size:0.82em;color:#888;margin-top:4px}
    .c-blue{color:#1a73e8}.c-purple{color:#7c3aed}.c-red{color:#dc3545}
    .c-orange{color:#fd7e14}.c-teal{color:#0d9488}.c-green{color:#28a745}
    .panel{background:#1a1a2e;border-radius:10px;padding:24px;
           margin-bottom:24px;border:1px solid #232340}
    .panel h2{font-size:1em;color:#1a73e8;margin-bottom:16px;
              border-bottom:1px solid #232340;padding-bottom:8px}
    table{width:100%;border-collapse:collapse;font-size:0.88em}
    th{background:#16213e;color:#aaa;padding:9px 12px;text-align:left;
       font-weight:600;font-size:0.82em;text-transform:uppercase;letter-spacing:.05em}
    td{padding:9px 12px;border-bottom:1px solid #232340;vertical-align:top}
    tr:hover td{background:#16213e}
    .badge-risk{padding:2px 8px;border-radius:4px;font-size:0.78em;
                font-weight:700;color:#fff}
    .risk-CRITICAL{background:#dc3545}.risk-HIGH{background:#fd7e14}
    .risk-MEDIUM{background:#ffc107;color:#333}.risk-LOW{background:#17a2b8}
    .risk-INFO{background:#6c757d}
    .charts-row{display:flex;gap:20px;margin-bottom:24px}
    .chart-box{background:#1a1a2e;border-radius:10px;padding:20px;flex:1;
               border:1px solid #232340}
    .cw{position:relative;height:260px}
    .chart-box h3{color:#aaa;font-size:0.9em;margin-bottom:14px}
    .empty{color:#555;padding:20px;text-align:center;font-size:0.9em}
    code{background:#0f0f1a;color:#7ec8e3;padding:2px 6px;border-radius:3px;
         font-size:0.85em}
    .disclaimer{background:#1a1200;border:1px solid #ffc107;border-radius:6px;
                padding:14px;margin-top:24px;font-size:0.82em;color:#ffc107}
    @media(max-width:768px){.cards{flex-direction:column}.charts-row{flex-direction:column}}
  </style>
</head>
<body>
<header>
  <h1>🔍 NetRecon Dashboard</h1>
  <span class="badge">v{{ version }}</span>
</header>
<nav>
  <a href="#overview"  class="active" onclick="showTab(this,'overview')">Overview</a>
  <a href="#hosts"     onclick="showTab(this,'hosts')">Hosts</a>
  <a href="#ports"     onclick="showTab(this,'ports')">Ports</a>
  <a href="#risks"     onclick="showTab(this,'risks')">Risks</a>
  <a href="#banners"   onclick="showTab(this,'banners')">Banners</a>
</nav>
<main>

<!-- ── OVERVIEW ── -->
<div id="tab-overview">
  <div class="cards">
    <div class="card"><div class="card-val c-blue">{{ summary.live_hosts }}</div>
      <div class="card-lbl">Live Hosts</div></div>
    <div class="card"><div class="card-val c-purple">{{ summary.total_ports }}</div>
      <div class="card-lbl">Open Ports</div></div>
    <div class="card"><div class="card-val c-red">{{ summary.critical }}</div>
      <div class="card-lbl">Critical Findings</div></div>
    <div class="card"><div class="card-val c-orange">{{ summary.high }}</div>
      <div class="card-lbl">High Findings</div></div>
    <div class="card"><div class="card-val c-teal">{{ summary.total_findings }}</div>
      <div class="card-lbl">Total Findings</div></div>
  </div>

  <div class="charts-row">
    <div class="chart-box" style="max-width:340px">
      <h3>Risk Distribution</h3>
      <div class="cw"><canvas id="riskChart"></canvas></div>
    </div>
    <div class="chart-box">
      <h3>Top Open Ports</h3>
      <div class="cw"><canvas id="portChart"></canvas></div>
    </div>
  </div>

  <div class="panel">
    <h2>Scan Metadata</h2>
    <table>
      <tr><th>Field</th><th>Value</th></tr>
      <tr><td>Target</td><td>{{ meta.target }}</td></tr>
      <tr><td>Start Time</td><td>{{ meta.start_time }}</td></tr>
      <tr><td>End Time</td><td>{{ meta.end_time }}</td></tr>
      <tr><td>Duration</td><td>{{ meta.duration }}</td></tr>
    </table>
  </div>
</div>

<!-- ── HOSTS ── -->
<div id="tab-hosts" style="display:none">
  <div class="panel">
    <h2>Live Hosts ({{ hosts|length }})</h2>
    {% if hosts %}
    <table>
      <thead><tr>
        <th>IP Address</th><th>Hostname</th><th>MAC</th>
        <th>Vendor</th><th>Location</th><th>ISP</th>
      </tr></thead>
      <tbody>
      {% for h in hosts %}
        {% set geo = geoip_map.get(h.ip, {}) %}
        <tr>
          <td><code>{{ h.ip }}</code></td>
          <td>{{ h.hostname or '—' }}</td>
          <td>{{ h.mac or '—' }}</td>
          <td>{{ h.vendor or '—' }}</td>
          <td>{{ [geo.get('city',''), geo.get('country','')]|select|join(', ') or '—' }}</td>
          <td>{{ geo.get('isp','—') }}</td>
        </tr>
      {% endfor %}
      </tbody>
    </table>
    {% else %}<div class="empty">No hosts discovered.</div>{% endif %}
  </div>
</div>

<!-- ── PORTS ── -->
<div id="tab-ports" style="display:none">
  <div class="panel">
    <h2>Open Ports &amp; Services</h2>
    {% if port_rows %}
    <table>
      <thead><tr>
        <th>IP</th><th>Port</th><th>Protocol</th>
        <th>Service</th><th>Version</th><th>OS</th>
      </tr></thead>
      <tbody>
      {% for pr in port_rows %}
        <tr>
          <td><code>{{ pr.ip }}</code></td>
          <td><b>{{ pr.port }}</b></td>
          <td>{{ pr.protocol }}</td>
          <td>{{ pr.service }}</td>
          <td>{{ pr.version or '—' }}</td>
          <td>{{ pr.os or '—' }}</td>
        </tr>
      {% endfor %}
      </tbody>
    </table>
    {% else %}<div class="empty">No open ports found.</div>{% endif %}
  </div>
</div>

<!-- ── RISKS ── -->
<div id="tab-risks" style="display:none">
  <div class="panel">
    <h2>Risk Findings ({{ total_findings }})</h2>
    {% if risk_findings %}
    <table>
      <thead><tr>
        <th>IP</th><th>Port</th><th>Service</th><th>Risk</th>
        <th>Description</th><th>Recommendation</th>
      </tr></thead>
      <tbody>
      {% for f in risk_findings %}
        <tr>
          <td><code>{{ f.ip }}</code></td>
          <td><b>{{ f.port }}</b></td>
          <td>{{ f.service_label }}</td>
          <td><span class="badge-risk risk-{{ f.risk_level }}">{{ f.risk_level }}</span></td>
          <td>{{ f.description[:200] }}</td>
          <td style="color:#5cbf80">{{ f.recommendation[:200] }}</td>
        </tr>
      {% endfor %}
      </tbody>
    </table>
    {% else %}<div class="empty">No risk findings.</div>{% endif %}
  </div>
</div>

<!-- ── BANNERS ── -->
<div id="tab-banners" style="display:none">
  <div class="panel">
    <h2>Banner Grabbing Results</h2>
    {% if banners %}
    <table>
      <thead><tr>
        <th>IP</th><th>Port</th><th>Protocol</th><th>Banner</th>
      </tr></thead>
      <tbody>
      {% for b in banners %}
        {% if b.banner %}
        <tr>
          <td><code>{{ b.ip }}</code></td>
          <td><b>{{ b.port }}</b></td>
          <td>{{ b.protocol|upper }}</td>
          <td><code>{{ b.banner[:200] }}</code></td>
        </tr>
        {% endif %}
      {% endfor %}
      </tbody>
    </table>
    {% else %}<div class="empty">No banners captured.</div>{% endif %}
  </div>
</div>

<div class="disclaimer">
  ⚠ <b>Legal Disclaimer:</b> NetRecon is for authorised security assessments only.
  Unauthorised use is illegal and unethical.
</div>

</main>

<script>
// Tab switching
function showTab(el, tab) {
  document.querySelectorAll('nav a').forEach(a => a.classList.remove('active'));
  el.classList.add('active');
  ['overview','hosts','ports','risks','banners'].forEach(t => {
    document.getElementById('tab-'+t).style.display = (t === tab ? '' : 'none');
  });
}

// Risk Distribution Doughnut
const riskCtx = document.getElementById('riskChart');
if (riskCtx) {
  new Chart(riskCtx, {
    type: 'doughnut',
    data: {
      labels: ['Critical','High','Medium','Low'],
      datasets: [{
        data: {{ risk_chart_data|tojson }},
        backgroundColor: ['#dc3545','#fd7e14','#ffc107','#17a2b8'],
        borderWidth: 0,
      }]
    },
    options: {
      plugins: { legend: { labels: { color: '#aaa', boxWidth: 14 } } },
      cutout: '65%', responsive: true, maintainAspectRatio: false,
    }
  });
}

// Top Ports Bar Chart
const portCtx = document.getElementById('portChart');
if (portCtx) {
  new Chart(portCtx, {
    type: 'bar',
    data: {
      labels: {{ port_chart_labels|tojson }},
      datasets: [{
        label: 'Count',
        data: {{ port_chart_counts|tojson }},
        backgroundColor: '#1a73e8',
        borderRadius: 4,
      }]
    },
    options: {
      plugins: { legend: { display: false } }, responsive: true, maintainAspectRatio: false,
      scales: {
        x: { ticks: { color:'#888' }, grid: { color:'#232340' } },
        y: { ticks: { color:'#888', stepSize:1 }, grid: { color:'#232340' } },
      },
    }
  });
}
</script>
</body>
</html>"""


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def dashboard():
    """Main dashboard view — renders inline HTML with Jinja2."""
    r = _report_data
    if not r:
        return "<h2>No report loaded. Pass --report path/to/report.json</h2>", 503

    meta    = r.get("meta", {})
    summary = r.get("summary", {})
    hosts   = r.get("hosts", [])
    geoip   = r.get("geoip_map", {})

    # Flatten port rows for display
    port_rows = []
    svc_lookup: dict = {}
    for sr in r.get("services", []):
        svc_lookup[sr["ip"]] = {s["port"]: s for s in sr.get("services", [])}
    os_lookup = {o["ip"]: o.get("os_name", "") for o in r.get("os_results", [])}

    for pr in r.get("port_results", []):
        for p in pr.get("open_ports", []):
            svc = svc_lookup.get(pr["ip"], {}).get(p["port"], {})
            port_rows.append({
                "ip":       pr["ip"],
                "port":     p["port"],
                "protocol": p["protocol"].upper(),
                "service":  svc.get("product", p.get("service", "")),
                "version":  svc.get("version", ""),
                "os":       os_lookup.get(pr["ip"], ""),
            })

    # Flatten risk findings
    risk_findings = []
    for rs in r.get("risk_summaries", []):
        for f in rs.get("findings", []):
            risk_findings.append({**f, "ip": rs["ip"]})

    # Chart data
    risk_counts = [
        summary.get("critical", 0),
        summary.get("high", 0),
        sum(
            1 for rs in r.get("risk_summaries", [])
            for f in rs.get("findings", [])
            if f.get("risk_level") == "MEDIUM"
        ),
        sum(
            1 for rs in r.get("risk_summaries", [])
            for f in rs.get("findings", [])
            if f.get("risk_level") == "LOW"
        ),
    ]

    from collections import Counter
    port_counter: Counter = Counter()
    for pr in r.get("port_results", []):
        for p in pr.get("open_ports", []):
            port_counter[str(p["port"])] += 1

    top_ports = port_counter.most_common(15)
    port_labels  = [x[0] for x in top_ports]
    port_counts  = [x[1] for x in top_ports]

    return render_template_string(
        DASHBOARD_HTML,
        version          = APP_VERSION,
        meta             = meta,
        summary          = summary,
        hosts            = hosts,
        geoip_map        = geoip,
        port_rows        = port_rows,
        risk_findings    = risk_findings,
        banners          = r.get("banners", []),
        total_findings   = summary.get("total_findings", 0),
        risk_chart_data  = risk_counts,
        port_chart_labels= port_labels,
        port_chart_counts= port_counts,
    )


@app.route("/api/summary")
def api_summary():
    """JSON API — scan summary statistics."""
    return jsonify(_report_data.get("summary", {}))


@app.route("/api/hosts")
def api_hosts():
    """JSON API — live host list."""
    return jsonify(_report_data.get("hosts", []))


@app.route("/api/risks")
def api_risks():
    """JSON API — all risk findings."""
    findings = []
    for rs in _report_data.get("risk_summaries", []):
        for f in rs.get("findings", []):
            findings.append({**f, "ip": rs["ip"]})
    return jsonify(findings)


@app.route("/api/ports")
def api_ports():
    """JSON API — open port data."""
    return jsonify(_report_data.get("port_results", []))


@app.route("/api/reload", methods=["POST"])
def api_reload():
    """JSON API — reload latest report from disk."""
    reports = sorted(glob.glob(os.path.join(REPORTS_DIR, "*.json")), key=os.path.getmtime)
    if not reports:
        return jsonify({"error": "No reports found"}), 404
    try:
        load_report(reports[-1])
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        logger.warning("Could not reload report %s: %s", reports[-1], exc)
        return jsonify({"error": "Latest report could not be loaded."}), 400
    return jsonify({"status": "ok", "loaded": os.path.basename(reports[-1])})


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def start_dashboard(
    report_path: Optional[str] = None,
    port: Optional[int] = None,
    host: Optional[str] = None,
) -> None:
    """
    Start the Flask dashboard.

    Args:
        report_path: Path to JSON report to load on start.
                     If None, loads the most recent report from REPORTS_DIR.
        port:        TCP port to listen on (default: ``config.FLASK_PORT``).
        host:        Interface to bind (default: ``config.FLASK_HOST``,
                     which is ``127.0.0.1``). Binding to ``0.0.0.0`` exposes
                     scan results to your network — the dashboard has no
                     authentication.
    """
    if report_path:
        load_report(report_path)
    else:
        reports = sorted(glob.glob(os.path.join(REPORTS_DIR, "*.json")), key=os.path.getmtime)
        if reports:
            load_report(reports[-1])
        else:
            print("[!] No report file found. Dashboard will show empty state.")

    run_host = host or FLASK_HOST
    run_port = port or FLASK_PORT
    if run_host not in ("127.0.0.1", "localhost", "::1"):
        print("[!] WARNING: dashboard has no authentication and is bound to "
              f"{run_host}. Anyone on the network can read scan results.")
    print(f"[*] NetRecon Dashboard running at http://{run_host}:{run_port}")
    app.run(host=run_host, port=run_port, debug=FLASK_DEBUG, use_reloader=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="NetRecon Dashboard")
    parser.add_argument("--report", help="Path to JSON report file")
    parser.add_argument("--port",   type=int, default=FLASK_PORT)
    parser.add_argument("--host",   default=FLASK_HOST,
                        help="Bind address (default: 127.0.0.1)")
    cli = parser.parse_args()
    start_dashboard(cli.report, port=cli.port, host=cli.host)
