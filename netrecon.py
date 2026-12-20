"""
netrecon.py — NetRecon Main Entry Point
=========================================
CLI orchestrator that wires all scan phases together:
  1. Host Discovery     → live host detection
  2. Port Scanning      → TCP SYN/connect scanning
  3. Service Detection  → version fingerprinting
  4. OS Fingerprinting  → TCP/IP stack analysis
  5. Banner Grabbing    → protocol-aware banner collection
  6. Risk Analysis      → rule-based severity scoring
  7. CVE Lookup         → NVD cross-reference (optional)
  8. GeoIP Detection    → geographic intelligence (optional)
  9. Report Generation  → TXT/JSON/CSV/HTML/PDF
  10. Dashboard Launch  → Flask real-time UI (optional)

⚠  LEGAL DISCLAIMER: This tool is for authorised security assessments
   and educational purposes ONLY. Unauthorised scanning is illegal.
   The authors accept zero liability for misuse.
"""

from __future__ import annotations

import argparse
import sys
import os
from datetime import datetime
from typing import List, Optional

# ── project root on path ──────────────────────────────────────────────────
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import (
    APP_BANNER,
    APP_NAME,
    APP_VERSION,
    DEFAULT_DEPTH,
    DEFAULT_OUTPUT,
    DEFAULT_HOST_TIMEOUT,
    DEFAULT_THREADS,
    DEFAULT_TIMEOUT,
    PORT_PRESETS,
)
from scanner.host_discovery  import discover_hosts
from scanner.port_scanner    import scan_ports
from scanner.service_detector import enumerate_services, ServiceDetector
from scanner.os_fingerprint  import fingerprint_os
from scanner.banner_grabber  import grab_banners
from analyzer.risk_engine    import RiskEngine, build_risk_totals
from analyzer.cve_lookup     import CVELookup, GeoIPLookup, ShodanLookup
from reports.reporter        import ScanReport, ReportGenerator
from utils.helpers           import (
    expand_targets, setup_logger, print_banner,
    print_info, print_success, print_warning, print_error,
    print_section, print_finding, print_table, Timer, validate_port_spec,
)

logger = setup_logger("netrecon.main")


def _bounded_int(minimum: int, maximum: int):
    """Build an argparse integer validator with inclusive bounds."""
    def parse(value: str) -> int:
        try:
            number = int(value)
        except ValueError as exc:
            raise argparse.ArgumentTypeError("must be an integer") from exc
        if not minimum <= number <= maximum:
            raise argparse.ArgumentTypeError(f"must be between {minimum} and {maximum}")
        return number
    return parse


# ---------------------------------------------------------------------------
# CLI Argument Parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    """Construct and return the argparse CLI parser."""
    parser = argparse.ArgumentParser(
        prog        = "netrecon",
        description = f"{APP_NAME} v{APP_VERSION} — Network Reconnaissance Framework",
        epilog      = "⚠  Only use against networks you are authorised to test.",
        formatter_class = argparse.RawDescriptionHelpFormatter,
    )

    # ── Target ──────────────────────────────────────────────────────────
    parser.add_argument(
        "-t", "--target",
        required = True,
        metavar  = "TARGET",
        help     = "Target: single IP, comma-list, or CIDR  (e.g. 192.168.1.0/24)",
    )
    parser.add_argument(
        "-p", "--ports",
        default  = None,
        metavar  = "PORTS",
        help     = "Port spec: 80, 1-1024, 22,80,443  (overrides --depth preset)",
    )

    # ── Scan Depth ───────────────────────────────────────────────────────
    parser.add_argument(
        "--depth",
        choices  = ["quick", "normal", "full"],
        default  = DEFAULT_DEPTH,
        help     = f"Scan depth preset (default: {DEFAULT_DEPTH})",
    )

    # ── Performance ──────────────────────────────────────────────────────
    parser.add_argument(
        "--timeout",
        type    = _bounded_int(1, 300),
        default = DEFAULT_TIMEOUT,
        metavar = "SEC",
        help    = f"Per-connection timeout for discovery/banner probes (default: {DEFAULT_TIMEOUT})",
    )
    parser.add_argument(
        "--host-timeout",
        type    = _bounded_int(1, 3600),
        default = DEFAULT_HOST_TIMEOUT,
        metavar = "SEC",
        help    = f"Max seconds nmap may spend per host in each phase (default: {DEFAULT_HOST_TIMEOUT})",
    )
    parser.add_argument(
        "--threads",
        type    = _bounded_int(1, 256),
        default = DEFAULT_THREADS,
        metavar = "N",
        help    = f"Thread pool size (default: {DEFAULT_THREADS})",
    )

    # ── Output ───────────────────────────────────────────────────────────
    parser.add_argument(
        "--output",
        default  = DEFAULT_OUTPUT,
        metavar  = "FORMAT",
        help     = "Output formats: txt,json,csv,html,pdf,all  (comma-separated, default: html)",
    )
    parser.add_argument(
        "--output-dir",
        default = None,
        metavar = "DIR",
        help    = "Output directory (default: reports/)",
    )

    # ── Optional Modules ─────────────────────────────────────────────────
    parser.add_argument(
        "--cve",
        action  = "store_true",
        help    = "Enable CVE lookup for detected services (requires internet)",
    )
    parser.add_argument(
        "--geoip",
        action  = "store_true",
        help    = "Enable GeoIP lookup for target IPs (requires internet)",
    )
    parser.add_argument(
        "--shodan",
        action  = "store_true",
        help    = "Enable Shodan integration (requires SHODAN_API_KEY env var)",
    )

    # ── Dashboard ────────────────────────────────────────────────────────
    parser.add_argument(
        "--dashboard",
        action  = "store_true",
        help    = "Launch Flask dashboard after scan completes",
    )
    parser.add_argument(
        "--dashboard-port",
        type    = _bounded_int(1, 65535),
        default = 5000,
        metavar = "PORT",
        help    = "Dashboard port (default: 5000)",
    )

    # ── Scan Phase Toggles ───────────────────────────────────────────────
    parser.add_argument("--skip-discovery",  action="store_true", help="Skip host discovery (assume all targets live)")
    parser.add_argument("--skip-os",         action="store_true", help="Skip OS fingerprinting")
    parser.add_argument("--skip-banners",    action="store_true", help="Skip banner grabbing")
    parser.add_argument("--skip-risk",       action="store_true", help="Skip risk analysis")

    parser.add_argument(
        "--version",
        action  = "version",
        version = f"%(prog)s {APP_VERSION}",
    )

    return parser


# ---------------------------------------------------------------------------
# Main Orchestrator
# ---------------------------------------------------------------------------

def run_scan(args: argparse.Namespace) -> Optional[str]:
    """
    Execute the full NetRecon scan pipeline.

    Args:
        args: Parsed CLI arguments namespace.

    Returns:
        Path to the primary report file, or None on failure.
    """
    total_timer = Timer()
    total_timer.start()
    start_time  = datetime.now()

    print_banner(APP_BANNER)
    logger.info("NetRecon %s scan started", APP_VERSION)
    logger.info("Target: %s | Depth: %s | Threads: %d | Timeout: %ds",
                args.target, args.depth, args.threads, args.timeout)

    # ── Initialise Report ────────────────────────────────────────────────
    report = ScanReport(
        target     = args.target,
        start_time = start_time,
        args       = vars(args),
    )

    # Validate all user-controlled scan parameters before network activity.
    try:
        if args.ports:
            args.ports = validate_port_spec(args.ports)
        output_formats = [item.strip().lower() for item in args.output.split(",") if item.strip()]
        allowed_formats = {"txt", "json", "csv", "html", "pdf", "all"}
        invalid_formats = sorted(set(output_formats) - allowed_formats)
        if not output_formats or invalid_formats:
            raise ValueError(
                "Unsupported output format(s): " + ", ".join(invalid_formats or ["<empty>"])
            )
        if args.dashboard and "all" not in output_formats and "json" not in output_formats:
            output_formats.append("json")
    except (AttributeError, ValueError) as exc:
        print_error(f"Invalid configuration: {exc}")
        return None

    # ── Expand Targets ───────────────────────────────────────────────────
    print_section("PHASE 0 — Target Expansion")
    try:
        all_targets = expand_targets(args.target)
    except ValueError as exc:
        print_error(f"Invalid target: {exc}")
        return None

    print_info(f"Expanded to {len(all_targets)} IP address(es)")

    # ── Phase 1: Host Discovery ──────────────────────────────────────────
    print_section("PHASE 1 — Host Discovery")
    if args.skip_discovery:
        print_warning("Discovery skipped — treating all targets as live")
        from scanner.host_discovery import HostResult
        live_hosts = [HostResult(ip=ip) for ip in all_targets]
    else:
        with Timer() as t:
            live_hosts = discover_hosts(
                targets = all_targets,
                timeout = args.timeout,
                threads = args.threads,
            )
        print_success(f"Found {len(live_hosts)} live host(s) in {t.elapsed_str}")

    if not live_hosts:
        print_warning("No live hosts found. Exiting.")
        return None

    report.live_hosts = [h.to_dict() for h in live_hosts]
    live_ips = [h.ip for h in live_hosts]

    # Print host table
    print_table(
        headers = ["IP Address", "Hostname", "MAC", "State"],
        rows    = [[h.ip, h.hostname, h.mac, h.state] for h in live_hosts],
        title   = "Live Hosts",
    )

    # ── Phase 2: Port Scanning ───────────────────────────────────────────
    print_section("PHASE 2 — Port Scanning")
    port_preset = PORT_PRESETS.get(args.depth, PORT_PRESETS["normal"])
    ports_spec  = args.ports or port_preset
    print_info(f"Scanning ports: {ports_spec[:60]}{'…' if len(ports_spec) > 60 else ''}")

    with Timer() as t:
        scan_results = scan_ports(
            hosts   = live_ips,
            depth   = args.depth,
            ports   = args.ports,
            timeout = args.host_timeout,
            threads = args.threads,
        )
    print_success(f"Port scan complete in {t.elapsed_str}")

    total_open = sum(len(r.open_ports) for r in scan_results)
    print_info(f"Total open ports discovered: {total_open}")
    report.port_results = [r.to_dict() for r in scan_results]

    # ── Phase 3: Service Enumeration ─────────────────────────────────────
    print_section("PHASE 3 — Service Enumeration")
    with Timer() as t:
        service_results = enumerate_services(
            scan_results = scan_results,
            timeout      = args.host_timeout,
        )
    print_success(f"Service enumeration complete in {t.elapsed_str}")
    report.services = [s.to_dict() for s in service_results]

    # Build service map for later phases
    from scanner.service_detector import ServiceDetector
    svc_map_by_ip = ServiceDetector.build_service_map(service_results)

    # ── Phase 4: OS Fingerprinting ───────────────────────────────────────
    if not args.skip_os:
        print_section("PHASE 4 — OS Fingerprinting")
        with Timer() as t:
            os_results = fingerprint_os(
                hosts   = live_ips,
                timeout = args.host_timeout,
            )
        print_success(f"OS fingerprinting complete in {t.elapsed_str}")
        os_errors = sorted({o.error for o in os_results if o.error})
        if os_errors:
            print_warning(f"OS detection incomplete: {os_errors[0]}")
        for osr in os_results:
            if osr.os_name:
                print_info(f"  {osr.ip} → {osr.os_name} ({osr.confidence}% confidence)")
        report.os_results = [o.to_dict() for o in os_results]

    # ── Phase 5: Banner Grabbing ─────────────────────────────────────────
    banner_map_by_ip: dict = {}
    if not args.skip_banners:
        print_section("PHASE 5 — Banner Grabbing")
        targets_to_grab = []
        for scan_result in scan_results:
            for port_r in scan_result.open_ports:
                targets_to_grab.append((scan_result.ip, port_r.port))

        with Timer() as t:
            banner_results = grab_banners(
                targets = targets_to_grab,
                timeout = args.timeout,
                threads = args.threads,
                service_map = svc_map_by_ip,
            )
        grabbed = sum(1 for b in banner_results if b.has_banner)
        print_success(f"Banner grabbing complete — {grabbed}/{len(targets_to_grab)} banners captured in {t.elapsed_str}")
        report.banners = [b.to_dict() for b in banner_results]

        # Build per-host banner lookup
        for b in banner_results:
            banner_map_by_ip.setdefault(b.ip, {})[b.port] = b.banner

    # ── Phase 6: Risk Analysis ───────────────────────────────────────────
    if not args.skip_risk:
        print_section("PHASE 6 — Risk Analysis")
        engine = RiskEngine()
        risk_summaries = []

        for scan_result in scan_results:
            ip         = scan_result.ip
            open_ports = scan_result.open_port_numbers
            svc_map    = svc_map_by_ip.get(ip, {})
            banner_map = banner_map_by_ip.get(ip, {})

            summary = engine.analyse(
                ip          = ip,
                open_ports  = open_ports,
                service_map = svc_map,
                banner_map  = banner_map,
            )
            risk_summaries.append(summary)

            # Print findings to console
            for finding in summary.findings:
                print_finding(
                    finding.risk_level,
                    f"{ip}:{finding.port} [{finding.service_label}] — {finding.description[:80]}",
                )

        totals = build_risk_totals(risk_summaries)
        print_success(
            f"Risk analysis complete — "
            f"C:{totals['CRITICAL']} H:{totals['HIGH']} "
            f"M:{totals['MEDIUM']} L:{totals['LOW']}"
        )
        report.risk_summaries = [rs.to_dict() for rs in risk_summaries]

    # ── Phase 7: CVE Lookup ──────────────────────────────────────────────
    if args.cve:
        print_section("PHASE 7 — CVE Lookup")
        cve_client = CVELookup()
        seen_services: set = set()

        for svc_result in service_results:
            for svc in svc_result.services:
                if svc.product:
                    key = f"{svc.product} {svc.version}".strip()
                    if key in seen_services:
                        continue
                    seen_services.add(key)
                    cves = cve_client.lookup(key)
                    if cves:
                        report.cve_map[key] = [c.to_dict() for c in cves]
                        print_info(f"  {key} → {len(cves)} CVE(s) found")
                        for cve in cves[:3]:
                            print_finding(
                                cve.severity or "MEDIUM",
                                f"{cve.cve_id} (CVSS {cve.cvss_score:.1f}): {cve.description[:80]}",
                            )

        print_success(f"CVE lookup complete — {len(report.cve_map)} service(s) cross-referenced")

    # ── Phase 8: GeoIP Detection ─────────────────────────────────────────
    if args.geoip:
        print_section("PHASE 8 — GeoIP Detection")
        geo_client = GeoIPLookup()
        for ip in live_ips:
            geo = geo_client.lookup(ip)
            report.geoip_map[ip] = geo.to_dict()
            if not geo.error:
                print_info(f"  {ip} → {geo.location_str} | ISP: {geo.isp}")

    # ── Phase 9: Shodan ──────────────────────────────────────────────────
    if args.shodan:
        print_section("PHASE 9 — Shodan Integration")
        shodan_client = ShodanLookup()
        if shodan_client.enabled:
            for ip in live_ips:
                result = shodan_client.lookup(ip)
                report.shodan_map[ip] = result.to_dict()
                if not result.error:
                    print_info(f"  {ip} → {result.org} | Ports: {result.ports[:5]}")
        else:
            print_warning("Shodan disabled — set SHODAN_API_KEY environment variable")

    # ── Finalise Report ──────────────────────────────────────────────────
    report.end_time = datetime.now()
    total_timer.stop()

    # ── Phase 10: Report Generation ──────────────────────────────────────
    print_section("PHASE 10 — Report Generation")
    output_dir = args.output_dir or None

    gen_kwargs = {"report": report}
    if output_dir:
        gen_kwargs["output_dir"] = output_dir

    generator = ReportGenerator(**gen_kwargs)
    outputs = generator.generate(formats=output_formats)
    if not outputs:
        print_error("No reports were generated. Check the selected output formats and report dependencies.")
        return None

    for fmt, path in outputs.items():
        print_success(f"  [{fmt.upper()}] → {path}")

    # ── Final Summary ────────────────────────────────────────────────────
    print_section("SCAN COMPLETE")
    print_info(f"Target           : {args.target}")
    print_info(f"Duration         : {total_timer.elapsed_str}")
    print_info(f"Live Hosts       : {len(live_hosts)}")
    print_info(f"Open Ports       : {total_open}")
    print_info(f"Risk Findings    : {report.total_findings}")
    print_info(f"Reports          : {', '.join(outputs.keys())}")

    logger.info(
        "Scan complete — %ds | %d hosts | %d ports | %d findings",
        int(total_timer.elapsed),
        len(live_hosts), total_open, report.total_findings,
    )

    primary_report = outputs.get("json") or outputs.get("html") or next(iter(outputs.values()), None)

    # ── Phase 11: Dashboard (optional) ───────────────────────────────────
    if args.dashboard:
        print_section("PHASE 11 — Dashboard")
        print_info(f"Starting dashboard at http://127.0.0.1:{args.dashboard_port}")
        try:
            from dashboard.app import start_dashboard
            start_dashboard(
                report_path = outputs.get("json"),
                port        = args.dashboard_port,
            )
        except ImportError as exc:
            print_error(f"Dashboard unavailable: {exc}")

    return primary_report


# ---------------------------------------------------------------------------
# Entry Point
# ---------------------------------------------------------------------------

def main() -> None:
    """Parse CLI arguments and launch the scan pipeline."""
    parser = build_parser()
    args   = parser.parse_args()

    try:
        result = run_scan(args)
        sys.exit(0 if result else 1)
    except KeyboardInterrupt:
        print_warning("\nScan interrupted by user.")
        logger.warning("Scan interrupted by user (KeyboardInterrupt)")
        sys.exit(130)
    except Exception as exc:
        print_error(f"Unhandled error: {exc}")
        logger.exception("Unhandled exception in main scan loop")
        sys.exit(1)


if __name__ == "__main__":
    main()
