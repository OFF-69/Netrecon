"""
reports/reporter.py — Report Generation Engine
================================================
Generates structured VAPT-grade reports from scan data in multiple
formats: TXT, JSON, CSV, HTML, and PDF.

Each report includes:
    - Scan metadata (target, timestamps, duration)
    - Live host list with hostname and GeoIP
    - Open ports per host
    - Service enumeration results
    - OS fingerprint data
    - Banner grab results
    - Risk findings with severity and remediation
    - CVE cross-references

Only use output of this module in authorised assessments.
"""

from __future__ import annotations

import csv
import html as html_lib
import json
import os
from datetime import datetime
from typing import Any, Dict, List, Optional

from config import (
    APP_NAME,
    APP_VERSION,
    REPORT_DISPLAY_FORMAT,
    REPORT_TIMESTAMP_FORMAT,
    REPORTS_DIR,
)
from utils.helpers import setup_logger

logger = setup_logger(__name__)


# ---------------------------------------------------------------------------
# Report Data Model
# ---------------------------------------------------------------------------

class ScanReport:
    """
    Centralised data container passed to every report renderer.

    Build this object incrementally as scan phases complete, then
    pass it to :class:`ReportGenerator` to produce all outputs.
    """

    def __init__(
        self,
        target:     str,
        start_time: datetime,
        args:       Optional[Dict] = None,
    ) -> None:
        self.target         = target
        self.start_time     = start_time
        self.end_time:  Optional[datetime] = None
        self.args           = args or {}

        # Populated by each scan phase
        self.live_hosts:    List[Dict] = []    # HostResult.to_dict()
        self.port_results:  List[Dict] = []    # HostScanResult.to_dict()
        self.services:      List[Dict] = []    # HostServiceResult.to_dict()
        self.os_results:    List[Dict] = []    # OSFingerprintResult.to_dict()
        self.banners:       List[Dict] = []    # BannerResult.to_dict()
        self.risk_summaries: List[Dict] = []   # HostRiskSummary.to_dict()
        self.cve_map:       Dict[str, List[Dict]] = {}   # service_key -> CVEs
        self.geoip_map:     Dict[str, Dict] = {}         # ip -> GeoIPResult.to_dict()
        self.shodan_map:    Dict[str, Dict] = {}         # ip -> ShodanResult.to_dict()

    # ------------------------------------------------------------------
    # Computed properties
    # ------------------------------------------------------------------

    @property
    def duration_str(self) -> str:
        """Human-readable scan duration."""
        if self.end_time is None:
            return "In progress"
        delta = self.end_time - self.start_time
        total = int(delta.total_seconds())
        mins, secs = divmod(total, 60)
        return f"{mins}m {secs}s" if mins else f"{secs}s"

    @property
    def total_open_ports(self) -> int:
        """Total open ports across all hosts."""
        return sum(
            len(h.get("open_ports", [])) for h in self.port_results
        )

    @property
    def total_findings(self) -> int:
        """Total risk findings across all hosts."""
        return sum(
            len(s.get("findings", [])) for s in self.risk_summaries
        )

    @property
    def critical_count(self) -> int:
        return sum(
            s.get("critical_count", 0) for s in self.risk_summaries
        )

    @property
    def high_count(self) -> int:
        return sum(s.get("high_count", 0) for s in self.risk_summaries)

    def to_dict(self) -> Dict:
        """Full serialisation for JSON export."""
        return {
            "meta": {
                "tool":       APP_NAME,
                "version":    APP_VERSION,
                "target":     self.target,
                "start_time": self.start_time.strftime(REPORT_DISPLAY_FORMAT),
                "end_time":   self.end_time.strftime(REPORT_DISPLAY_FORMAT) if self.end_time else "",
                "duration":   self.duration_str,
                "args":       self.args,
            },
            "summary": {
                "live_hosts":    len(self.live_hosts),
                "total_ports":   self.total_open_ports,
                "total_findings": self.total_findings,
                "critical":      self.critical_count,
                "high":          self.high_count,
            },
            "hosts":         self.live_hosts,
            "port_results":  self.port_results,
            "services":      self.services,
            "os_results":    self.os_results,
            "banners":       self.banners,
            "risk_summaries": self.risk_summaries,
            "cve_map":       self.cve_map,
            "geoip_map":     self.geoip_map,
            "shodan_map":    self.shodan_map,
        }


# ---------------------------------------------------------------------------
# Report Generator
# ---------------------------------------------------------------------------

class ReportGenerator:
    """
    Renders a :class:`ScanReport` into one or more output formats.

    Args:
        report:     Completed scan report data.
        output_dir: Destination directory (default: ``reports/``).
    """

    def __init__(
        self,
        report:     ScanReport,
        output_dir: str = REPORTS_DIR,
    ) -> None:
        self.report     = report
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)

        ts = report.start_time.strftime(REPORT_TIMESTAMP_FORMAT)
        safe_target = report.target.replace("/", "_").replace(",", "_")
        self._base_name = f"netrecon_{safe_target}_{ts}"

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def generate(self, formats: List[str]) -> Dict[str, str]:
        """
        Generate reports in the requested formats.

        Args:
            formats: List of format strings: txt, json, csv, html, pdf, all.

        Returns:
            Dict mapping format name to output file path.
        """
        if "all" in formats:
            formats = ["txt", "json", "csv", "html", "pdf"]

        outputs: Dict[str, str] = {}
        dispatch = {
            "txt":  self._write_txt,
            "json": self._write_json,
            "csv":  self._write_csv,
            "html": self._write_html,
            "pdf":  self._write_pdf,
        }

        for fmt in formats:
            fmt = fmt.lower().strip()
            writer = dispatch.get(fmt)
            if writer is None:
                logger.warning("Unknown report format: %s", fmt)
                continue
            try:
                path = writer()
                outputs[fmt] = path
                logger.info("Report written [%s]: %s", fmt.upper(), path)
            except Exception as exc:  # noqa: BLE001
                logger.error("Report generation failed [%s]: %s", fmt, exc)

        return outputs

    # ------------------------------------------------------------------
    # TXT Report
    # ------------------------------------------------------------------

    def _write_txt(self) -> str:
        """Write plain-text report."""
        path  = os.path.join(self.output_dir, f"{self._base_name}.txt")
        r     = self.report
        lines = []

        def h1(title):
            lines.append("\n" + "=" * 70)
            lines.append(f"  {title}")
            lines.append("=" * 70)

        def h2(title):
            lines.append(f"\n  [{title}]")
            lines.append("  " + "-" * 50)

        lines.append(f"{'=' * 70}")
        lines.append(f"  {APP_NAME} v{APP_VERSION} — Reconnaissance Report")
        lines.append(f"{'=' * 70}")
        lines.append(f"  Target    : {r.target}")
        lines.append(f"  Start     : {r.start_time.strftime(REPORT_DISPLAY_FORMAT)}")
        lines.append(f"  End       : {r.end_time.strftime(REPORT_DISPLAY_FORMAT) if r.end_time else 'N/A'}")
        lines.append(f"  Duration  : {r.duration_str}")
        lines.append(f"  Live Hosts: {len(r.live_hosts)}")
        lines.append(f"  Open Ports: {r.total_open_ports}")
        lines.append(f"  Findings  : {r.total_findings} "
                     f"(Critical:{r.critical_count} High:{r.high_count})")

        h1("LIVE HOSTS")
        for host in r.live_hosts:
            geo = r.geoip_map.get(host["ip"], {})
            loc = f"{geo.get('city', '')}, {geo.get('country', '')}".strip(", ")
            lines.append(
                f"  {host['ip']:<18} {host.get('hostname',''):<30} "
                f"{loc}"
            )

        h1("PORT SCAN RESULTS")
        for pr in r.port_results:
            h2(pr["ip"])
            for p in pr.get("open_ports", []):
                svc = p.get("service", "unknown")
                lines.append(
                    f"    {p['port']:<6}/{p['protocol']:<4}  "
                    f"{p['state']:<10} {svc}"
                )

        h1("SERVICE ENUMERATION")
        for sr in r.services:
            h2(sr["ip"])
            for s in sr.get("services", []):
                lines.append(
                    f"    {s['port']:<6}  {s['name']:<12} "
                    f"{s['product']} {s['version']} {s['extra_info']}"
                )

        h1("OS FINGERPRINTING")
        for osr in r.os_results:
            if osr.get("os_name"):
                lines.append(
                    f"  {osr['ip']:<18} {osr['os_name']} "
                    f"(confidence: {osr['confidence']}%)"
                )

        h1("BANNER GRABBING")
        for b in r.banners:
            if b.get("banner"):
                lines.append(
                    f"  {b['ip']}:{b['port']} [{b['protocol'].upper()}]  "
                    f"{b['banner'][:120]}"
                )

        h1("RISK FINDINGS")
        for rs in r.risk_summaries:
            if not rs.get("findings"):
                continue
            h2(f"{rs['ip']} — Overall Risk: {rs['overall_risk']}")
            for f in rs["findings"]:
                lines.append(
                    f"    [{f['risk_level']:8s}] Port {f['port']} — {f['service_label']}"
                )
                lines.append(f"             {f['description'][:100]}")
                lines.append(f"             ↳ {f['recommendation'][:100]}")

        h1("RECOMMENDATIONS SUMMARY")
        seen = set()
        for rs in r.risk_summaries:
            for f in rs.get("findings", []):
                key = f["recommendation"]
                if key not in seen:
                    seen.add(key)
                    lines.append(f"  • {f['service_label']} (port {f['port']}): "
                                 f"{f['recommendation']}")

        lines.append("\n" + "=" * 70)
        lines.append("  ⚠  LEGAL DISCLAIMER")
        lines.append("=" * 70)
        lines.append(
            "  This report was generated by NetRecon for use in authorised "
            "security assessments only.\n"
            "  Unauthorised use of this tool or its output is illegal and "
            "unethical.\n"
            "  The authors accept no liability for misuse."
        )
        lines.append("=" * 70 + "\n")

        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))

        return path

    # ------------------------------------------------------------------
    # JSON Report
    # ------------------------------------------------------------------

    def _write_json(self) -> str:
        """Write machine-readable JSON report."""
        path = os.path.join(self.output_dir, f"{self._base_name}.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.report.to_dict(), fh, indent=2, default=str)
        return path

    # ------------------------------------------------------------------
    # CSV Report
    # ------------------------------------------------------------------

    def _write_csv(self) -> str:
        """Write CSV report (one row per finding)."""
        path = os.path.join(self.output_dir, f"{self._base_name}.csv")
        headers = [
            "IP", "Hostname", "Port", "Protocol", "Service",
            "Product", "Version", "OS", "Risk Level",
            "Description", "Recommendation",
        ]

        # Build service and OS lookup maps
        svc_map: Dict[str, Dict[int, Dict]] = {}
        for sr in self.report.services:
            svc_map[sr["ip"]] = {
                s["port"]: s for s in sr.get("services", [])
            }

        os_map: Dict[str, str] = {
            o["ip"]: o.get("os_name", "") for o in self.report.os_results
        }

        host_map: Dict[str, str] = {
            h["ip"]: h.get("hostname", "") for h in self.report.live_hosts
        }

        rows = []
        for rs in self.report.risk_summaries:
            ip       = rs["ip"]
            hostname = host_map.get(ip, "")
            os_name  = os_map.get(ip, "")

            for finding in rs.get("findings", []):
                port = finding["port"]
                svc  = svc_map.get(ip, {}).get(port, {})
                rows.append([
                    ip, hostname,
                    port,
                    svc.get("protocol", "tcp"),
                    svc.get("name",    finding.get("service_label", "")),
                    svc.get("product",  ""),
                    svc.get("version",  ""),
                    os_name,
                    finding["risk_level"],
                    finding["description"][:200],
                    finding["recommendation"][:200],
                ])

        def spreadsheet_safe(value: Any) -> Any:
            """Prevent untrusted scan data becoming a spreadsheet formula."""
            if not isinstance(value, str):
                return value
            probe = value.lstrip("\ufeff\t\r\n ")
            if probe.startswith(("=", "+", "-", "@")):
                return "'" + value
            return value

        with open(path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow(headers)
            writer.writerows([[spreadsheet_safe(value) for value in row] for row in rows])

        return path

    # ------------------------------------------------------------------
    # HTML Report
    # ------------------------------------------------------------------

    def _write_html(self) -> str:
        """Write interactive HTML report with embedded CSS."""
        path = os.path.join(self.output_dir, f"{self._base_name}.html")
        r    = self.report

        # Risk colour map
        risk_colours = {
            "CRITICAL": "#dc3545",
            "HIGH":     "#fd7e14",
            "MEDIUM":   "#ffc107",
            "LOW":      "#17a2b8",
            "INFO":     "#6c757d",
        }

        def esc(value: Any) -> str:
            return html_lib.escape(str(value if value is not None else ""), quote=True)

        def badge(risk: str) -> str:
            safe_risk = esc(risk)
            colour = risk_colours.get(str(risk).upper(), "#6c757d")
            return (
                f'<span style="background:{colour};color:#fff;padding:2px 8px;'
                f'border-radius:4px;font-size:0.8em;font-weight:bold">{safe_risk}</span>'
            )

        def row(*cells) -> str:
            tds = "".join(f"<td>{esc(cell)}</td>" for cell in cells)
            return f"<tr>{tds}</tr>"

        def row_html(*cells) -> str:
            """Render only internally constructed, already-escaped HTML cells."""
            return "<tr>" + "".join(f"<td>{cell}</td>" for cell in cells) + "</tr>"

        def section(title: str, content: str) -> str:
            return (
                f'<div class="section">'
                f'<h2>{title}</h2>'
                f'{content}'
                f'</div>'
            )

        # --- Scan Summary Cards ---
        summary_html = f"""
        <div class="cards">
          <div class="card blue">
            <div class="card-val">{len(r.live_hosts)}</div>
            <div class="card-lbl">Live Hosts</div>
          </div>
          <div class="card purple">
            <div class="card-val">{r.total_open_ports}</div>
            <div class="card-lbl">Open Ports</div>
          </div>
          <div class="card red">
            <div class="card-val">{r.critical_count}</div>
            <div class="card-lbl">Critical</div>
          </div>
          <div class="card orange">
            <div class="card-val">{r.high_count}</div>
            <div class="card-lbl">High</div>
          </div>
          <div class="card teal">
            <div class="card-val">{r.total_findings}</div>
            <div class="card-lbl">Total Findings</div>
          </div>
        </div>"""

        # --- Hosts Table ---
        host_rows = ""
        for h in r.live_hosts:
            geo = r.geoip_map.get(h["ip"], {})
            loc = ", ".join(filter(None, [geo.get("city"), geo.get("country")]))
            host_rows += row(h["ip"], h.get("hostname", ""), h.get("mac", ""),
                             h.get("vendor", ""), loc, geo.get("isp", ""))
        hosts_table = f"""
        <table>
          <thead><tr>
            <th>IP Address</th><th>Hostname</th><th>MAC</th>
            <th>Vendor</th><th>Location</th><th>ISP</th>
          </tr></thead>
          <tbody>{host_rows}</tbody>
        </table>"""

        # --- Open Ports Table ---
        port_rows = ""
        for pr in r.port_results:
            svc_data = next(
                (s for s in r.services if s["ip"] == pr["ip"]), {}
            )
            svc_by_port = {s["port"]: s for s in svc_data.get("services", [])}
            os_info = next(
                (o for o in r.os_results if o["ip"] == pr["ip"]), {}
            )
            for p in pr.get("open_ports", []):
                svc = svc_by_port.get(p["port"], {})
                port_rows += row(
                    pr["ip"],
                    p["port"],
                    p["protocol"].upper(),
                    p["state"],
                    svc.get("product", p.get("service", "")),
                    svc.get("version", ""),
                    os_info.get("os_name", ""),
                )
        ports_table = f"""
        <table>
          <thead><tr>
            <th>IP</th><th>Port</th><th>Protocol</th><th>State</th>
            <th>Service / Product</th><th>Version</th><th>OS</th>
          </tr></thead>
          <tbody>{port_rows}</tbody>
        </table>"""

        # --- Banner Table ---
        banner_rows = ""
        for b in r.banners:
            if b.get("banner"):
                banner_rows += row_html(
                    esc(b["ip"]), esc(b["port"]),
                    esc(str(b["protocol"]).upper()),
                    f'<code style="font-size:0.8em">{esc(b["banner"][:200])}</code>',
                )
        banners_table = (
            f"<table><thead><tr><th>IP</th><th>Port</th>"
            f"<th>Protocol</th><th>Banner</th></tr></thead>"
            f"<tbody>{banner_rows}</tbody></table>"
            if banner_rows else "<p>No banners captured.</p>"
        )

        # --- Risk Findings Table ---
        finding_rows = ""
        for rs in r.risk_summaries:
            for f in rs.get("findings", []):
                cves = ", ".join(f.get("cve_ids", []))
                finding_rows += (
                    f"<tr>"
                    f"<td>{esc(rs['ip'])}</td>"
                    f"<td>{esc(f['port'])}</td>"
                    f"<td>{esc(f['service_label'])}</td>"
                    f"<td>{badge(f['risk_level'])}</td>"
                    f"<td>{esc(f['description'][:200])}</td>"
                    f"<td style='color:#155724'>{esc(f['recommendation'][:200])}</td>"
                    f"<td>{esc(cves)}</td>"
                    f"</tr>"
                )
        risk_table = (
            f"<table><thead><tr><th>IP</th><th>Port</th><th>Service</th>"
            f"<th>Risk</th><th>Description</th><th>Recommendation</th>"
            f"<th>CVEs</th></tr></thead>"
            f"<tbody>{finding_rows}</tbody></table>"
            if finding_rows else "<p>No risk findings.</p>"
        )

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"/>
  <meta name="viewport" content="width=device-width,initial-scale=1"/>
  <title>{esc(APP_NAME)} Report — {esc(r.target)}</title>
  <style>
    *{{box-sizing:border-box;margin:0;padding:0}}
    body{{font-family:'Segoe UI',Arial,sans-serif;background:#f4f6f9;color:#333}}
    header{{background:#1a1a2e;color:#fff;padding:24px 40px}}
    header h1{{font-size:1.8em;margin-bottom:4px}}
    header .sub{{color:#aaa;font-size:0.9em}}
    .meta{{background:#16213e;color:#ccc;padding:12px 40px;
           display:flex;gap:40px;font-size:0.85em}}
    .meta span b{{color:#fff}}
    main{{padding:30px 40px}}
    .section{{background:#fff;border-radius:8px;padding:24px;
              margin-bottom:24px;box-shadow:0 2px 8px rgba(0,0,0,.08)}}
    .section h2{{font-size:1.1em;margin-bottom:16px;color:#1a1a2e;
                 border-bottom:2px solid #e8ecef;padding-bottom:8px}}
    .cards{{display:flex;gap:16px;flex-wrap:wrap;margin-bottom:24px}}
    .card{{border-radius:8px;padding:20px 28px;color:#fff;
           flex:1;min-width:140px;text-align:center}}
    .card-val{{font-size:2.4em;font-weight:700}}
    .card-lbl{{font-size:0.85em;opacity:.85;margin-top:4px}}
    .blue{{background:#1a73e8}}.purple{{background:#7c3aed}}
    .red{{background:#dc3545}}.orange{{background:#e67e22}}
    .teal{{background:#0d9488}}
    table{{width:100%;border-collapse:collapse;font-size:0.9em}}
    th{{background:#1a1a2e;color:#fff;padding:10px 12px;text-align:left}}
    td{{padding:9px 12px;border-bottom:1px solid #e8ecef;vertical-align:top}}
    tr:hover td{{background:#f8f9fa}}
    code{{background:#f1f3f4;padding:2px 6px;border-radius:3px}}
    footer{{text-align:center;padding:20px;color:#999;font-size:0.8em}}
    .disclaimer{{background:#fff3cd;border:1px solid #ffc107;
                 border-radius:6px;padding:16px;margin-top:24px;
                 font-size:0.85em}}
  </style>
</head>
<body>
<header>
  <h1>🔍 {esc(APP_NAME)} — Reconnaissance Report</h1>
  <div class="sub">Automated Network Reconnaissance &amp; Port Analysis Tool v{esc(APP_VERSION)}</div>
</header>
<div class="meta">
  <span><b>Target:</b> {esc(r.target)}</span>
  <span><b>Start:</b> {r.start_time.strftime(REPORT_DISPLAY_FORMAT)}</span>
  <span><b>End:</b> {r.end_time.strftime(REPORT_DISPLAY_FORMAT) if r.end_time else 'N/A'}</span>
  <span><b>Duration:</b> {r.duration_str}</span>
</div>
<main>
  {summary_html}
  {section("🖥 Live Hosts", hosts_table)}
  {section("🔓 Open Ports &amp; Services", ports_table)}
  {section("📋 Banner Grabbing", banners_table)}
  {section("⚠ Risk Findings", risk_table)}
  <div class="disclaimer">
    <strong>⚠ Legal Disclaimer:</strong> This report was generated by {APP_NAME}
    for use in <em>authorised</em> security assessments only.
    Unauthorised use of this tool or its output is illegal and unethical.
    The authors accept no liability for misuse.
  </div>
</main>
<footer>Generated by {APP_NAME} v{APP_VERSION} on {r.start_time.strftime(REPORT_DISPLAY_FORMAT)}</footer>
</body>
</html>"""

        with open(path, "w", encoding="utf-8") as fh:
            fh.write(html)

        return path

    # ------------------------------------------------------------------
    # PDF Report
    # ------------------------------------------------------------------

    def _write_pdf(self) -> str:
        """Write professional VAPT-style PDF report using ReportLab."""
        path = os.path.join(self.output_dir, f"{self._base_name}.pdf")

        try:
            from reportlab.lib import colors
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib.units import cm
            from reportlab.platypus import (
                SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
                HRFlowable, PageBreak,
            )
            from xml.sax.saxutils import escape as xml_escape
        except ImportError:
            logger.error("reportlab not installed — PDF export unavailable. "
                         "Run: pip install reportlab")
            return ""

        r      = self.report
        doc    = SimpleDocTemplate(
            path,
            pagesize    = A4,
            topMargin   = 2 * cm,
            bottomMargin= 2 * cm,
            leftMargin  = 2 * cm,
            rightMargin = 2 * cm,
        )

        styles  = getSampleStyleSheet()
        title_s = ParagraphStyle(
            "Title", parent=styles["Heading1"],
            fontSize=22, textColor=colors.HexColor("#1a1a2e"), spaceAfter=6,
        )
        h2_s = ParagraphStyle(
            "H2", parent=styles["Heading2"],
            fontSize=13, textColor=colors.HexColor("#1a73e8"), spaceAfter=4,
        )
        body_s = styles["BodyText"]
        body_s.fontSize = 9

        risk_colour_map = {
            "CRITICAL": colors.HexColor("#dc3545"),
            "HIGH":     colors.HexColor("#fd7e14"),
            "MEDIUM":   colors.HexColor("#ffc107"),
            "LOW":      colors.HexColor("#17a2b8"),
            "INFO":     colors.HexColor("#6c757d"),
        }

        def tbl(data, col_widths=None):
            t = Table(data, colWidths=col_widths, repeatRows=1)
            t.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a1a2e")),
                ("TEXTCOLOR",  (0, 0), (-1, 0), colors.white),
                ("FONTNAME",   (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE",   (0, 0), (-1, -1), 8),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1),
                 [colors.white, colors.HexColor("#f4f6f9")]),
                ("GRID",       (0, 0), (-1, -1), 0.25, colors.HexColor("#dee2e6")),
                ("VALIGN",     (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING",(0, 0), (-1, -1), 6),
                ("RIGHTPADDING",(0, 0), (-1, -1), 6),
            ]))
            return t

        elements = []

        # Cover
        elements.append(Paragraph(APP_NAME, title_s))
        elements.append(Paragraph("Reconnaissance &amp; Port Analysis Report", h2_s))
        elements.append(HRFlowable(width="100%", thickness=1,
                                   color=colors.HexColor("#1a73e8")))
        elements.append(Spacer(1, 0.3 * cm))

        meta = [
            ["Target",    r.target],
            ["Start",     r.start_time.strftime(REPORT_DISPLAY_FORMAT)],
            ["End",       r.end_time.strftime(REPORT_DISPLAY_FORMAT) if r.end_time else "N/A"],
            ["Duration",  r.duration_str],
            ["Live Hosts",str(len(r.live_hosts))],
            ["Open Ports",str(r.total_open_ports)],
            ["Findings",  str(r.total_findings)],
        ]
        elements.append(tbl(meta, col_widths=[4 * cm, 14 * cm]))
        elements.append(Spacer(1, 0.5 * cm))

        # Hosts
        elements.append(Paragraph("Live Hosts", h2_s))
        host_data = [["IP Address", "Hostname", "MAC", "Location"]]
        for h in r.live_hosts:
            geo = r.geoip_map.get(h["ip"], {})
            loc = ", ".join(filter(None, [geo.get("city"), geo.get("country")]))
            host_data.append([h["ip"], h.get("hostname", ""),
                               h.get("mac", ""), loc])
        elements.append(tbl(host_data))
        elements.append(Spacer(1, 0.5 * cm))

        # Open Ports
        elements.append(Paragraph("Open Ports &amp; Services", h2_s))
        port_data = [["IP", "Port", "Protocol", "Service", "Version"]]
        for pr in r.port_results:
            svc_data = next((s for s in r.services if s["ip"] == pr["ip"]), {})
            svc_by_port = {s["port"]: s for s in svc_data.get("services", [])}
            for p in pr.get("open_ports", []):
                svc = svc_by_port.get(p["port"], {})
                port_data.append([
                    pr["ip"], str(p["port"]), p["protocol"].upper(),
                    svc.get("product", p.get("service", "")),
                    svc.get("version", ""),
                ])
        elements.append(tbl(port_data))
        elements.append(PageBreak())

        # Risk Findings
        elements.append(Paragraph("Risk Findings", h2_s))
        risk_data = [["IP", "Port", "Service", "Risk", "Recommendation"]]
        for rs in r.risk_summaries:
            for f in rs.get("findings", []):
                risk_data.append([
                    rs["ip"], str(f["port"]), f["service_label"],
                    f["risk_level"],
                    Paragraph(xml_escape(str(f["recommendation"][:150])), body_s),
                ])
        rt = Table(risk_data, colWidths=[3*cm, 1.5*cm, 3*cm, 2*cm, 8.5*cm],
                   repeatRows=1)
        rt.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a1a2e")),
            ("TEXTCOLOR",  (0, 0), (-1, 0), colors.white),
            ("FONTNAME",   (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE",   (0, 0), (-1, -1), 8),
            ("GRID",       (0, 0), (-1, -1), 0.25, colors.HexColor("#dee2e6")),
            ("VALIGN",     (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.white, colors.HexColor("#f4f6f9")]),
        ]))
        # Colour-code the risk column
        for row_idx, rs in enumerate(r.risk_summaries, start=0):
            for col_offset, f in enumerate(rs.get("findings", []), start=0):
                actual_row = row_idx + col_offset + 1
                colour = risk_colour_map.get(f["risk_level"], colors.gray)
                rt.setStyle(TableStyle([
                    ("TEXTCOLOR", (3, actual_row), (3, actual_row), colour),
                    ("FONTNAME",  (3, actual_row), (3, actual_row), "Helvetica-Bold"),
                ]))
        elements.append(rt)

        # Disclaimer
        elements.append(Spacer(1, 1 * cm))
        disclaimer = ParagraphStyle(
            "disc", parent=body_s,
            backColor=colors.HexColor("#fff3cd"),
            borderColor=colors.HexColor("#ffc107"),
            borderWidth=1, borderPadding=8,
        )
        elements.append(Paragraph(
            "<b>Legal Disclaimer:</b> This report was generated for use in "
            "authorised security assessments only. Unauthorised use is illegal "
            "and unethical. The authors accept no liability for misuse.",
            disclaimer,
        ))

        doc.build(elements)
        return path
