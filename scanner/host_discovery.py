"""
scanner/host_discovery.py — Host Discovery Module
===================================================
Detects live hosts on the network using ICMP ping sweep (via nmap)
and fallback TCP probing.  Supports single IPs, comma-separated
lists, and CIDR notation.

Only use against networks you are authorised to test.
"""

from __future__ import annotations

import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional

import nmap

from config import DEFAULT_THREADS, DEFAULT_TIMEOUT, MAX_THREADS
from utils.helpers import setup_logger, resolve_hostname, reverse_dns

logger = setup_logger(__name__)


# ---------------------------------------------------------------------------
# Result dataclass
# ---------------------------------------------------------------------------

class HostResult:
    """Lightweight container for a discovered live host."""

    __slots__ = (
        "ip", "hostname", "mac", "vendor", "state",
        "latency_ms", "os_guess",
    )

    def __init__(
        self,
        ip: str,
        hostname: Optional[str] = None,
        mac: Optional[str] = None,
        vendor: Optional[str] = None,
        state: str = "up",
        latency_ms: Optional[float] = None,
        os_guess: Optional[str] = None,
    ) -> None:
        self.ip          = ip
        self.hostname    = hostname or reverse_dns(ip) or ""
        self.mac         = mac or ""
        self.vendor      = vendor or ""
        self.state       = state
        self.latency_ms  = latency_ms
        self.os_guess    = os_guess or ""

    def to_dict(self) -> Dict:
        """Serialize to plain dict for JSON/report output."""
        return {
            "ip":         self.ip,
            "hostname":   self.hostname,
            "mac":        self.mac,
            "vendor":     self.vendor,
            "state":      self.state,
            "latency_ms": self.latency_ms,
            "os_guess":   self.os_guess,
        }

    def __repr__(self) -> str:
        return (
            f"HostResult(ip={self.ip!r}, hostname={self.hostname!r}, "
            f"state={self.state!r})"
        )


# ---------------------------------------------------------------------------
# Discovery Engine
# ---------------------------------------------------------------------------

class HostDiscovery:
    """
    Orchestrates live-host detection across one or more targets.

    Strategy:
        1. **nmap ping sweep** (``-sn``) — fast ICMP + ARP probing.
        2. **TCP fallback** — if nmap sweep misses a target,
           attempt a TCP connect to port 80 or 443.
        3. **Parallel execution** — each IP is probed in its own
           thread for maximum throughput.

    Args:
        timeout: Per-probe timeout in seconds.
        threads: Maximum concurrent worker threads.
    """

    def __init__(
        self,
        timeout: int = DEFAULT_TIMEOUT,
        threads: int = DEFAULT_THREADS,
    ) -> None:
        if timeout < 1:
            raise ValueError("timeout must be at least 1 second.")
        if not 1 <= threads <= MAX_THREADS:
            raise ValueError(f"threads must be between 1 and {MAX_THREADS}.")
        self.timeout = timeout
        self.threads = threads

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def discover(self, targets: List[str]) -> List[HostResult]:
        """
        Run host discovery across *targets* and return only live hosts.

        Args:
            targets: Flat list of IPv4 strings produced by
                     :func:`utils.helpers.expand_targets`.

        Returns:
            List of :class:`HostResult` objects for reachable hosts,
            sorted by IP address.
        """
        logger.info("Host discovery started — %d target(s)", len(targets))

        live: List[HostResult] = []

        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            future_map = {
                pool.submit(self._probe_single, ip): ip
                for ip in targets
            }
            for future in as_completed(future_map):
                ip = future_map[future]
                try:
                    result = future.result()
                    if result and result.state == "up":
                        live.append(result)
                        logger.debug("Host UP: %s (%s)", result.ip, result.hostname)
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Discovery error for %s: %s", ip, exc)

        # Sort by IP numerically
        live.sort(key=lambda r: list(map(int, r.ip.split("."))))
        logger.info("Discovery complete — %d live host(s) found", len(live))
        return live

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _probe_single(self, ip: str) -> Optional[HostResult]:
        """
        Probe a single IP with nmap ping sweep; fall back to TCP probe.

        Args:
            ip: IPv4 address string.

        Returns:
            :class:`HostResult` if the host is reachable, else ``None``.
        """
        # 1. nmap ICMP/ARP sweep
        result = self._nmap_ping(ip)
        if result:
            return result

        # 2. TCP fallback (useful when ICMP is blocked)
        if self._tcp_probe(ip, port=80) or self._tcp_probe(ip, port=443):
            logger.debug("TCP fallback confirmed host: %s", ip)
            return HostResult(ip=ip, state="up")

        return HostResult(ip=ip, state="down")

    def _nmap_ping(self, ip: str) -> Optional[HostResult]:
        """
        Use nmap ``-sn`` (no-port / ping scan) to check reachability.

        Args:
            ip: IPv4 address string.

        Returns:
            Populated :class:`HostResult` if UP, else ``None``.
        """
        try:
            # python-nmap stores mutable scan state; create one scanner per
            # worker instead of sharing a single instance across threads.
            nm = nmap.PortScanner()
            args = f"-sn --host-timeout {self.timeout}s"
            nm.scan(hosts=ip, arguments=args)

            if ip not in nm.all_hosts():
                return None

            host_data = nm[ip]
            state = host_data.state()

            if state != "up":
                return None

            # Extract extra details when available
            mac    = host_data.get("addresses", {}).get("mac", "")
            vendor = ""
            if mac:
                vendor_info = host_data.get("vendor", {})
                vendor = vendor_info.get(mac, "")

            latency = None
            try:
                latency = float(host_data["status"].get("reason_ttl", 0)) or None
            except (KeyError, TypeError, ValueError):
                pass

            return HostResult(
                ip=ip,
                mac=mac,
                vendor=vendor,
                state="up",
                latency_ms=latency,
            )

        except nmap.PortScannerError as exc:
            logger.error("nmap error probing %s: %s", ip, exc)
            return None
        except Exception as exc:  # noqa: BLE001
            logger.warning("Unexpected error probing %s: %s", ip, exc)
            return None

    def _tcp_probe(self, ip: str, port: int = 80) -> bool:
        """
        Attempt a raw TCP connect to *ip*:*port*.

        Args:
            ip:   Target IPv4 string.
            port: TCP port to probe (default 80).

        Returns:
            ``True`` if connection succeeds within timeout, else ``False``.
        """
        try:
            with socket.create_connection((ip, port), timeout=self.timeout):
                return True
        except (socket.timeout, ConnectionRefusedError, OSError):
            return False


# ---------------------------------------------------------------------------
# Convenience wrapper
# ---------------------------------------------------------------------------

def discover_hosts(
    targets: List[str],
    timeout: int = DEFAULT_TIMEOUT,
    threads: int = DEFAULT_THREADS,
) -> List[HostResult]:
    """
    Module-level convenience function for host discovery.

    Args:
        targets: List of IPv4 strings to probe.
        timeout: Probe timeout in seconds.
        threads: Worker thread count.

    Returns:
        List of live :class:`HostResult` objects.
    """
    engine = HostDiscovery(timeout=timeout, threads=threads)
    return engine.discover(targets)
