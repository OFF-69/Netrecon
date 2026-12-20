"""
scanner/service_detector.py — Service Enumeration Module
==========================================================
Performs deep service version detection on open ports using nmap
``-sV`` with configurable intensity.  Returns structured service
metadata including name, product, version, CPE, and extra info.

Only use against authorised targets.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

import nmap

from config import DEFAULT_HOST_TIMEOUT, NMAP_TIMING
from scanner.port_scanner import HostScanResult
from utils.helpers import setup_logger

logger = setup_logger(__name__)


# ---------------------------------------------------------------------------
# Data Container
# ---------------------------------------------------------------------------

@dataclass
class ServiceInfo:
    """
    Detailed service metadata for a single port.

    Attributes:
        port:        Port number.
        protocol:    Transport protocol (tcp/udp).
        state:       Port state (open/closed/filtered).
        name:        Generic service name (e.g. ``http``).
        product:     Software product name (e.g. ``Apache httpd``).
        version:     Version string (e.g. ``2.4.54``).
        extra_info:  Additional nmap detail (e.g. ``(Ubuntu)``).
        cpe:         Common Platform Enumeration string list.
        tunnel:      SSL/TLS tunnel indicator (ssl/tls or empty).
        method:      nmap detection method (probed/table).
        conf:        nmap confidence score (0–10).
    """

    port:       int
    protocol:   str        = "tcp"
    state:      str        = "open"
    name:       str        = ""
    product:    str        = ""
    version:    str        = ""
    extra_info: str        = ""
    cpe:        List[str]  = field(default_factory=list)
    tunnel:     str        = ""
    method:     str        = ""
    conf:       int        = 0

    @property
    def display_name(self) -> str:
        """Human-readable service name (product + version or name)."""
        parts = filter(None, [self.product, self.version, self.extra_info])
        detail = " ".join(parts).strip()
        return detail if detail else (self.name or "unknown")

    @property
    def full_version(self) -> str:
        """Combined product + version string."""
        return f"{self.product} {self.version}".strip()

    def to_dict(self) -> Dict:
        """Serialise to plain dict."""
        return {
            "port":        self.port,
            "protocol":    self.protocol,
            "state":       self.state,
            "name":        self.name,
            "product":     self.product,
            "version":     self.version,
            "extra_info":  self.extra_info,
            "cpe":         self.cpe,
            "tunnel":      self.tunnel,
            "method":      self.method,
            "conf":        self.conf,
            "display_name": self.display_name,
        }


@dataclass
class HostServiceResult:
    """All service data for a single host."""

    ip:       str
    services: List[ServiceInfo] = field(default_factory=list)

    def get_service(self, port: int) -> Optional[ServiceInfo]:
        """Return :class:`ServiceInfo` for *port*, or ``None``."""
        for svc in self.services:
            if svc.port == port:
                return svc
        return None

    def to_dict(self) -> Dict:
        """Serialise to plain dict."""
        return {
            "ip":       self.ip,
            "services": [s.to_dict() for s in self.services],
        }


# ---------------------------------------------------------------------------
# Detector
# ---------------------------------------------------------------------------

class ServiceDetector:
    """
    Runs nmap ``-sV`` with adjustable intensity on open ports.

    Args:
        timeout:   Per-host timeout in seconds.
        intensity: nmap version-intensity (0 = light … 9 = all probes).
                   Default 5 balances speed vs accuracy.
    """

    def __init__(
        self,
        timeout:   int = DEFAULT_HOST_TIMEOUT,
        intensity: int = 5,
    ) -> None:
        self.timeout   = timeout
        self.intensity = max(0, min(9, intensity))

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def enumerate(
        self,
        scan_results: List[HostScanResult],
    ) -> List[HostServiceResult]:
        """
        Perform service enumeration for every host in *scan_results*.

        Args:
            scan_results: Port scan results produced by
                          :class:`scanner.port_scanner.PortScanner`.

        Returns:
            List of :class:`HostServiceResult` objects.
        """
        logger.info(
            "Service enumeration started — %d host(s)", len(scan_results)
        )

        results: List[HostServiceResult] = []

        for host_scan in scan_results:
            if not host_scan.open_ports:
                logger.debug("No open ports for %s — skipping", host_scan.ip)
                results.append(HostServiceResult(ip=host_scan.ip))
                continue

            host_result = self._enumerate_host(host_scan)
            results.append(host_result)

        logger.info("Service enumeration complete — %d host(s)", len(results))
        return results

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _enumerate_host(self, host_scan: HostScanResult) -> HostServiceResult:
        """
        Run ``-sV`` against open ports on a single host.

        Args:
            host_scan: Port scan result for the target host.

        Returns:
            Populated :class:`HostServiceResult`.
        """
        ip    = host_scan.ip
        ports = ",".join(str(p) for p in host_scan.open_port_numbers)

        if not ports:
            return HostServiceResult(ip=ip)

        nm    = nmap.PortScanner()
        args  = (
            f"-sV --version-intensity {self.intensity} "
            f"-p {ports} "
            f"-{NMAP_TIMING} "
            f"--host-timeout {self.timeout}s"
        )

        try:
            nm.scan(hosts=ip, arguments=args)
        except nmap.PortScannerError as exc:
            logger.error("Service scan failed for %s: %s", ip, exc)
            return HostServiceResult(ip=ip)

        host_result = HostServiceResult(ip=ip)

        if ip not in nm.all_hosts():
            return host_result

        host = nm[ip]

        for proto in host.all_protocols():
            port_dict = host[proto]
            for port_num, info in sorted(port_dict.items()):
                # Parse CPE list (nmap may return dict or list)
                raw_cpe = info.get("cpe", "")
                if isinstance(raw_cpe, str):
                    cpe_list = [raw_cpe] if raw_cpe else []
                elif isinstance(raw_cpe, dict):
                    cpe_list = list(raw_cpe.keys())
                else:
                    cpe_list = list(raw_cpe)

                svc = ServiceInfo(
                    port       = port_num,
                    protocol   = proto,
                    state      = info.get("state", "open"),
                    name       = info.get("name", ""),
                    product    = info.get("product", ""),
                    version    = info.get("version", ""),
                    extra_info = info.get("extrainfo", ""),
                    cpe        = [c for c in cpe_list if c],
                    tunnel     = info.get("tunnel", ""),
                    method     = info.get("method", ""),
                    conf       = int(info.get("conf", 0)),
                )
                host_result.services.append(svc)
                logger.debug(
                    "Service: %s:%d → %s %s",
                    ip, port_num, svc.product, svc.version,
                )

        return host_result

    # ------------------------------------------------------------------
    # Static helpers
    # ------------------------------------------------------------------

    @staticmethod
    def build_service_map(
        host_results: List[HostServiceResult],
    ) -> Dict[str, Dict[int, ServiceInfo]]:
        """
        Build a lookup dict ``{ip: {port: ServiceInfo}}``.

        Args:
            host_results: Output from :meth:`enumerate`.

        Returns:
            Nested dict for O(1) port-to-service lookups.
        """
        mapping: Dict[str, Dict[int, ServiceInfo]] = {}
        for hr in host_results:
            mapping[hr.ip] = {s.port: s for s in hr.services}
        return mapping


# ---------------------------------------------------------------------------
# Convenience wrapper
# ---------------------------------------------------------------------------

def enumerate_services(
    scan_results: List[HostScanResult],
    timeout:   int = DEFAULT_HOST_TIMEOUT,
    intensity: int = 5,
) -> List[HostServiceResult]:
    """
    Module-level convenience function for service enumeration.

    Args:
        scan_results: Port scan results.
        timeout:      Per-host nmap timeout.
        intensity:    nmap version-intensity (0–9).

    Returns:
        List of :class:`HostServiceResult` objects.
    """
    detector = ServiceDetector(timeout=timeout, intensity=intensity)
    return detector.enumerate(scan_results)
