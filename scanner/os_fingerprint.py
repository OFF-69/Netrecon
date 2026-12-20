"""
scanner/os_fingerprint.py — OS Fingerprinting Module
======================================================
Leverages nmap's TCP/IP stack fingerprinting (``-O``) to identify
the target operating system, device type, and CPE.

Requires root / sudo privileges for OS detection to work.
Only use against authorised targets.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

import nmap

from config import DEFAULT_HOST_TIMEOUT, NMAP_TIMING
from utils.helpers import setup_logger

logger = setup_logger(__name__)


# ---------------------------------------------------------------------------
# Data Container
# ---------------------------------------------------------------------------

@dataclass
class OSMatch:
    """A single OS candidate returned by nmap fingerprinting."""

    name:          str
    accuracy:      int          # 0–100 (nmap confidence %)
    os_family:     str = ""     # e.g. Linux, Windows, Cisco
    os_gen:        str = ""     # e.g. 2.6.X, 10, IOS
    os_type:       str = ""     # e.g. general purpose, router, switch
    vendor:        str = ""     # e.g. Microsoft, Linux
    cpe:           List[str] = field(default_factory=list)

    def to_dict(self) -> Dict:
        """Serialise to plain dict."""
        return {
            "name":      self.name,
            "accuracy":  self.accuracy,
            "os_family": self.os_family,
            "os_gen":    self.os_gen,
            "os_type":   self.os_type,
            "vendor":    self.vendor,
            "cpe":       self.cpe,
        }


@dataclass
class OSFingerprintResult:
    """
    OS fingerprint outcome for a single host.

    Attributes:
        ip:          Target IPv4 address.
        best_match:  Highest-confidence :class:`OSMatch` (or ``None``).
        all_matches: Full list of candidates sorted by accuracy.
        error:       Non-empty if fingerprinting encountered an error.
    """

    ip:          str
    best_match:  Optional[OSMatch]  = None
    all_matches: List[OSMatch]      = field(default_factory=list)
    error:       str                = ""

    @property
    def os_name(self) -> str:
        """Best-guess OS name or empty string."""
        return self.best_match.name if self.best_match else ""

    @property
    def os_type(self) -> str:
        """Device type of best match or empty string."""
        return self.best_match.os_type if self.best_match else ""

    @property
    def confidence(self) -> int:
        """Accuracy score of best match (0–100)."""
        return self.best_match.accuracy if self.best_match else 0

    def to_dict(self) -> Dict:
        """Serialise to plain dict."""
        return {
            "ip":          self.ip,
            "os_name":     self.os_name,
            "os_type":     self.os_type,
            "confidence":  self.confidence,
            "error":       self.error,
            "all_matches": [m.to_dict() for m in self.all_matches],
        }


# ---------------------------------------------------------------------------
# Fingerprinter
# ---------------------------------------------------------------------------

class OSFingerprinter:
    """
    Runs nmap ``-O`` against target hosts to identify their OS.

    Args:
        timeout:    Per-host timeout in seconds.
        aggressive: If ``True``, adds ``--osscan-guess`` for better
                    accuracy at the cost of more network traffic.
    """

    def __init__(
        self,
        timeout:    int  = DEFAULT_HOST_TIMEOUT,
        aggressive: bool = False,
    ) -> None:
        self.timeout    = timeout
        self.aggressive = aggressive

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def fingerprint(self, hosts: List[str]) -> List[OSFingerprintResult]:
        """
        OS-fingerprint each host in *hosts*.

        Args:
            hosts: IPv4 strings of target hosts.

        Returns:
            List of :class:`OSFingerprintResult` objects.
        """
        logger.info("OS fingerprinting started — %d host(s)", len(hosts))
        results = [self._fingerprint_single(ip) for ip in hosts]
        logger.info("OS fingerprinting complete")
        return results

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _fingerprint_single(self, ip: str) -> OSFingerprintResult:
        """
        Run ``-O`` against a single host.

        Args:
            ip: Target IPv4 string.

        Returns:
            Populated :class:`OSFingerprintResult`.
        """
        nm   = nmap.PortScanner()
        args = (
            f"-O "
            f"-{NMAP_TIMING} "
            f"--host-timeout {self.timeout}s "
            f"--max-retries 1 "
            f"-p 22,80,443,445 "        # small port subset to trigger OS probe
        )
        if self.aggressive:
            args += " --osscan-guess"

        try:
            nm.scan(hosts=ip, arguments=args)
        except nmap.PortScannerError as exc:
            msg = str(exc)
            logger.error("OS fingerprint error for %s: %s", ip, msg)
            # Common failure: requires root
            if "requires root" in msg.lower() or "root" in msg.lower():
                msg = "OS detection requires root/sudo privileges."
            return OSFingerprintResult(ip=ip, error=msg)

        if ip not in nm.all_hosts():
            return OSFingerprintResult(ip=ip, error="Host not in nmap results.")

        host = nm[ip]
        raw_os = host.get("osmatch", [])

        if not raw_os:
            return OSFingerprintResult(ip=ip, error="No OS matches found.")

        matches: List[OSMatch] = []

        for entry in raw_os:
            # Extract osclass details (first class block)
            os_classes = entry.get("osclass", [])
            os_family  = ""
            os_gen     = ""
            os_type    = ""
            vendor     = ""
            cpe_list: List[str] = []

            if os_classes:
                first = os_classes[0]
                os_family = first.get("osfamily", "")
                os_gen    = first.get("osgen", "")
                os_type   = first.get("type", "")
                vendor    = first.get("vendor", "")
                raw_cpe   = first.get("cpe", [])
                if isinstance(raw_cpe, list):
                    cpe_list = raw_cpe
                elif isinstance(raw_cpe, str) and raw_cpe:
                    cpe_list = [raw_cpe]

            match = OSMatch(
                name      = entry.get("name", "Unknown"),
                accuracy  = int(entry.get("accuracy", 0)),
                os_family = os_family,
                os_gen    = os_gen,
                os_type   = os_type,
                vendor    = vendor,
                cpe       = cpe_list,
            )
            matches.append(match)

        # Sort descending by accuracy
        matches.sort(key=lambda m: m.accuracy, reverse=True)

        result = OSFingerprintResult(
            ip          = ip,
            best_match  = matches[0] if matches else None,
            all_matches = matches,
        )

        logger.info(
            "OS detected: %s → %s (accuracy: %d%%)",
            ip, result.os_name, result.confidence,
        )

        return result


# ---------------------------------------------------------------------------
# Convenience wrapper
# ---------------------------------------------------------------------------

def fingerprint_os(
    hosts: List[str],
    timeout:    int  = DEFAULT_HOST_TIMEOUT,
    aggressive: bool = False,
) -> List[OSFingerprintResult]:
    """
    Module-level convenience function for OS fingerprinting.

    Args:
        hosts:      IPv4 strings of target hosts.
        timeout:    Per-host timeout.
        aggressive: Enable ``--osscan-guess`` for better accuracy.

    Returns:
        List of :class:`OSFingerprintResult` objects.
    """
    fp = OSFingerprinter(timeout=timeout, aggressive=aggressive)
    return fp.fingerprint(hosts)
