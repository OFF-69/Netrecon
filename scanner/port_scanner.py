"""
scanner/port_scanner.py — Port Scanner Module
===============================================
Performs TCP SYN (with root) or TCP Connect (without root) scanning
via python-nmap.  Supports open / closed / filtered detection, custom
port ranges, and fast / full scan modes.

Requires ``nmap`` to be installed on the host system.
Privileged SYN scans (``-sS``) require root / sudo.

Only use against authorised targets.
"""

from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Dict, List, Optional

import nmap

from config import (
    DEFAULT_THREADS,
    DEFAULT_HOST_TIMEOUT,
    NMAP_TIMING,
    PORT_PRESETS,
    MAX_THREADS,
)
from utils.helpers import setup_logger, validate_port_spec

logger = setup_logger(__name__)


# ---------------------------------------------------------------------------
# Data Containers
# ---------------------------------------------------------------------------

@dataclass
class PortResult:
    """Represents the scan outcome for a single port on a single host."""

    port:     int
    protocol: str  = "tcp"
    state:    str  = "unknown"    # open | closed | filtered | open|filtered
    reason:   str  = ""           # syn-ack | rst | no-response …
    service:  str  = ""           # nmap service name (quick lookup)


@dataclass
class HostScanResult:
    """Aggregated port scan results for one host."""

    ip:           str
    open_ports:   List[PortResult] = field(default_factory=list)
    closed_ports: List[int]        = field(default_factory=list)
    filtered_ports: List[int]      = field(default_factory=list)
    scan_time:    float            = 0.0
    nmap_command: str              = ""

    @property
    def open_port_numbers(self) -> List[int]:
        """Sorted list of open port integers."""
        return sorted(p.port for p in self.open_ports)

    def to_dict(self) -> Dict:
        """Serialise to plain dict."""
        return {
            "ip":              self.ip,
            "open_ports":      [
                {
                    "port":     p.port,
                    "protocol": p.protocol,
                    "state":    p.state,
                    "reason":   p.reason,
                    "service":  p.service,
                }
                for p in self.open_ports
            ],
            "closed_count":    len(self.closed_ports),
            "filtered_count":  len(self.filtered_ports),
            "scan_time_s":     round(self.scan_time, 2),
        }


def _to_float(value) -> float:
    """Coerce nmap's string-typed stat values (e.g. ``'0.13'``) to float."""
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

class PortScanner:
    """
    Wraps python-nmap to perform configurable TCP port scanning.

    Scan depth:
        - ``quick``  — scans the top ~15 well-known ports.
        - ``normal`` — scans ports 1–1024.
        - ``full``   — scans all 65535 ports (slow).
        - custom     — any comma / range string accepted by nmap.

    Args:
        depth:   Scan depth preset key or raw port specification.
        timeout: Per-host timeout in seconds.
        threads: Worker threads for parallel host scanning.
    """

    def __init__(
        self,
        depth: str          = "normal",
        ports: Optional[str] = None,
        timeout: int         = DEFAULT_HOST_TIMEOUT,
        threads: int         = DEFAULT_THREADS,
    ) -> None:
        self.depth = depth.lower()
        if self.depth not in PORT_PRESETS:
            raise ValueError("depth must be one of: quick, normal, full.")
        self.ports = validate_port_spec(ports or PORT_PRESETS[self.depth])
        if timeout < 1:
            raise ValueError("timeout must be at least 1 second.")
        if not 1 <= threads <= MAX_THREADS:
            raise ValueError(f"threads must be between 1 and {MAX_THREADS}.")
        self.timeout = timeout
        self.threads = threads
        # On platforms without geteuid (notably native Windows), use the
        # unprivileged TCP-connect mode rather than failing at construction.
        self._root = bool(getattr(os, "geteuid", lambda: 1)() == 0)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def scan_hosts(self, hosts: List[str]) -> List[HostScanResult]:
        """
        Scan *hosts* in parallel and return per-host results.

        Args:
            hosts: List of IPv4 strings (live hosts from discovery).

        Returns:
            List of :class:`HostScanResult` objects.
        """
        logger.info(
            "Port scan started — %d host(s) | ports=%s | depth=%s | "
            "root=%s | threads=%d",
            len(hosts), self.ports, self.depth, self._root, self.threads,
        )

        results: List[HostScanResult] = []

        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            future_map = {
                pool.submit(self._scan_single, ip): ip
                for ip in hosts
            }
            for future in as_completed(future_map):
                ip = future_map[future]
                try:
                    result = future.result()
                    results.append(result)
                    logger.info(
                        "Scan complete: %s — %d open port(s)",
                        ip, len(result.open_ports),
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.error("Scan error for %s: %s", ip, exc)
                    results.append(HostScanResult(ip=ip))

        # Sort by IP
        results.sort(key=lambda r: list(map(int, r.ip.split("."))))
        logger.info("Port scan complete — %d host(s) processed", len(results))
        return results

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _scan_single(self, ip: str) -> HostScanResult:
        """
        Run nmap against a single host and parse its output.

        Args:
            ip: Target IPv4 string.

        Returns:
            Populated :class:`HostScanResult`.
        """
        nm = nmap.PortScanner()

        # Choose scan type based on privilege level
        scan_type = "-sS" if self._root else "-sT"

        nmap_args = (
            f"{scan_type} -p {self.ports} "
            f"-{NMAP_TIMING} "
            f"--host-timeout {self.timeout}s "
            f"--open"            # only return open ports for speed
        )

        try:
            nm.scan(hosts=ip, arguments=nmap_args)
        except nmap.PortScannerError as exc:
            logger.error("nmap failed for %s: %s", ip, exc)
            return HostScanResult(ip=ip)

        result = HostScanResult(
            ip=ip,
            nmap_command=nm.command_line(),
            scan_time=_to_float(nm.scanstats().get("elapsed", 0.0)),
        )

        if ip not in nm.all_hosts():
            logger.debug("Host %s not in nmap results (down/filtered)", ip)
            return result

        host = nm[ip]

        for proto in host.all_protocols():
            port_dict = host[proto]
            for port_num, port_info in sorted(port_dict.items()):
                state = port_info.get("state", "unknown")
                pr = PortResult(
                    port     = port_num,
                    protocol = proto,
                    state    = state,
                    reason   = port_info.get("reason", ""),
                    service  = port_info.get("name", ""),
                )

                if state == "open":
                    result.open_ports.append(pr)
                elif state == "closed":
                    result.closed_ports.append(port_num)
                elif "filtered" in state:
                    result.filtered_ports.append(port_num)

        return result

    # ------------------------------------------------------------------
    # Nmap argument builder (exposed for testing / debugging)
    # ------------------------------------------------------------------

    def build_nmap_args(self) -> str:
        """Return the validated Nmap arguments that would be used for a scan."""
        scan_type = "-sS" if self._root else "-sT"
        base = (
            f"{scan_type} -p {self.ports} "
            f"-{NMAP_TIMING} --host-timeout {self.timeout}s --open"
        )
        return base


# ---------------------------------------------------------------------------
# Convenience wrapper
# ---------------------------------------------------------------------------

def scan_ports(
    hosts: List[str],
    depth: str          = "normal",
    ports: Optional[str] = None,
    timeout: int         = DEFAULT_HOST_TIMEOUT,
    threads: int         = DEFAULT_THREADS,
) -> List[HostScanResult]:
    """
    Module-level convenience function for port scanning.

    Args:
        hosts:   Live host IP strings to scan.
        depth:   Preset depth key (quick/normal/full) or custom ports.
        ports:   Explicit port specification (overrides depth preset).
        timeout: Per-host timeout.
        threads: Worker thread count.

    Returns:
        List of :class:`HostScanResult` objects.
    """
    scanner = PortScanner(
        depth=depth, ports=ports, timeout=timeout, threads=threads
    )
    return scanner.scan_hosts(hosts)
