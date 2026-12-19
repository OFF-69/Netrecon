"""
analyzer/risk_engine.py — Risk Analysis Engine
================================================
Rule-based engine that evaluates open ports and detected services
against a known-risk registry, assigns severity levels, and produces
actionable remediation recommendations.

Risk Levels (CVSS-inspired):
    CRITICAL  — Immediate exploitation risk; highest business impact.
    HIGH      — Significant risk; likely exploitable by skilled attacker.
    MEDIUM    — Moderate risk; requires specific conditions or privileges.
    LOW       — Informational finding; minimal direct exploit potential.
    INFO      — Configuration note; no inherent risk.

Only use the output of this module in authorised assessments.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from config import ALWAYS_CRITICAL_PORTS, RISK_RULES
from utils.helpers import setup_logger

logger = setup_logger(__name__)

# Severity ordering for sorting (highest first)
_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


# ---------------------------------------------------------------------------
# Data Containers
# ---------------------------------------------------------------------------

@dataclass
class RiskFinding:
    """
    A single risk finding for one (host, port) combination.

    Attributes:
        ip:             Target IPv4 address.
        port:           Port number flagged.
        service_label:  Human-readable service name (e.g. ``FTP``).
        risk_level:     Severity string (CRITICAL/HIGH/MEDIUM/LOW/INFO).
        description:    Why this port/service is risky.
        recommendation: Specific remediation guidance.
        cve_ids:        Optional CVE IDs linked to this finding.
    """

    ip:             str
    port:           int
    service_label:  str
    risk_level:     str
    description:    str
    recommendation: str
    cve_ids:        List[str] = field(default_factory=list)

    @property
    def severity_rank(self) -> int:
        """Numeric severity for sorting (0 = most severe)."""
        return _SEVERITY_ORDER.get(self.risk_level.upper(), 99)

    def to_dict(self) -> Dict:
        """Serialise to plain dict."""
        return {
            "ip":             self.ip,
            "port":           self.port,
            "service_label":  self.service_label,
            "risk_level":     self.risk_level,
            "description":    self.description,
            "recommendation": self.recommendation,
            "cve_ids":        self.cve_ids,
        }


@dataclass
class HostRiskSummary:
    """Aggregated risk findings for a single host."""

    ip:       str
    findings: List[RiskFinding] = field(default_factory=list)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.risk_level == "CRITICAL")

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.risk_level == "HIGH")

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.risk_level == "MEDIUM")

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.risk_level == "LOW")

    @property
    def overall_risk(self) -> str:
        """Derive overall host risk from worst finding."""
        if self.critical_count:
            return "CRITICAL"
        if self.high_count:
            return "HIGH"
        if self.medium_count:
            return "MEDIUM"
        if self.low_count:
            return "LOW"
        return "INFO"

    def to_dict(self) -> Dict:
        """Serialise to plain dict."""
        return {
            "ip":             self.ip,
            "overall_risk":   self.overall_risk,
            "critical_count": self.critical_count,
            "high_count":     self.high_count,
            "medium_count":   self.medium_count,
            "low_count":      self.low_count,
            "findings":       [f.to_dict() for f in self.findings],
        }


# ---------------------------------------------------------------------------
# Risk Engine
# ---------------------------------------------------------------------------

class RiskEngine:
    """
    Evaluates scan data against the risk rule registry in ``config.py``
    and produces prioritised findings with remediation guidance.

    Usage::

        engine  = RiskEngine()
        summary = engine.analyse(host_ip, open_ports, service_map)
    """

    # Additional contextual rules applied on top of the port rules
    _BANNER_RISK_PATTERNS = [
        # (regex, risk_level, description, recommendation)
        # Patterns are matched case-insensitively against the grabbed banner
        # or the nmap product/version string. They are heuristics: a match
        # means "check this", not "confirmed vulnerable".
        (
            r"vsftpd\s+2\.3\.4",
            "CRITICAL",
            "vsFTPd 2.3.4 shipped with a malicious backdoor (CVE-2011-2523).",
            "Upgrade vsFTPd immediately and investigate the host for compromise.",
        ),
        (
            r"ProFTPD\s+1\.3\.(?:[0-4]|5(?![a-z]))",
            "HIGH",
            "ProFTPD up to 1.3.5 may allow unauthenticated file copy via "
            "mod_copy (CVE-2015-3306) if that module is enabled.",
            "Upgrade ProFTPD to a current release or disable mod_copy.",
        ),
        (
            r"OpenSSH[_\s]+[1-5]\.",
            "HIGH",
            "Very old OpenSSH release (5.x or earlier) with many known CVEs.",
            "Upgrade OpenSSH to a currently supported release.",
        ),
        (
            r"Apache(?:/| )2\.[0-3]\.",
            "HIGH",
            "End-of-life Apache HTTP Server branch (2.3 or earlier).",
            "Upgrade to a supported Apache 2.4.x release and review configuration.",
        ),
        (
            r"Microsoft-IIS/[1-7]\.",
            "HIGH",
            "End-of-life Microsoft IIS version (7.x or earlier).",
            "Move to a supported Windows Server / IIS version and apply updates.",
        ),
        (
            r"nginx/1\.[0-9]\.",
            "MEDIUM",
            "Very old nginx release (1.0 - 1.9) disclosed in the banner.",
            "Upgrade nginx and set `server_tokens off;` to hide the version.",
        ),
    ]

    def __init__(self) -> None:
        import re
        self._re = re

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def analyse(
        self,
        ip:          str,
        open_ports:  List[int],
        service_map: Optional[Dict[int, any]] = None,
        banner_map:  Optional[Dict[int, str]] = None,
    ) -> HostRiskSummary:
        """
        Run risk analysis against a host's open ports and service data.

        Args:
            ip:          Target IPv4 string.
            open_ports:  List of open port integers.
            service_map: ``{port: ServiceInfo}`` from service detector.
            banner_map:  ``{port: banner_string}`` from banner grabber.

        Returns:
            :class:`HostRiskSummary` with all risk findings.
        """
        service_map = service_map or {}
        banner_map  = banner_map  or {}
        findings: List[RiskFinding] = []

        for port in open_ports:
            finding = self._evaluate_port(ip, port, service_map, banner_map)
            if finding:
                findings.append(finding)

        # Sort: CRITICAL → HIGH → MEDIUM → LOW → INFO
        findings.sort(key=lambda f: f.severity_rank)

        summary = HostRiskSummary(ip=ip, findings=findings)
        logger.debug(
            "Risk analysis: %s — %d finding(s) [C:%d H:%d M:%d L:%d]",
            ip, len(findings),
            summary.critical_count, summary.high_count,
            summary.medium_count,  summary.low_count,
        )
        return summary

    def analyse_all(
        self,
        scan_data: List[Dict],
    ) -> List[HostRiskSummary]:
        """
        Convenience method to analyse a list of host scan dicts.

        Each dict must have:
            - ``ip``          : str
            - ``open_ports``  : List[int]
            - ``service_map`` : Dict[int, any]  (optional)
            - ``banner_map``  : Dict[int, str]  (optional)

        Args:
            scan_data: List of per-host dicts.

        Returns:
            List of :class:`HostRiskSummary` objects.
        """
        return [
            self.analyse(
                ip         = d["ip"],
                open_ports = d.get("open_ports", []),
                service_map= d.get("service_map", {}),
                banner_map = d.get("banner_map", {}),
            )
            for d in scan_data
        ]

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _evaluate_port(
        self,
        ip:          str,
        port:        int,
        service_map: Dict,
        banner_map:  Dict,
    ) -> Optional[RiskFinding]:
        """
        Evaluate a single port and produce a :class:`RiskFinding`.

        Priority:
            1. Banner-pattern match (version-specific overrides).
            2. Port-rule registry lookup (``config.RISK_RULES``).
            3. Always-critical port override.
            4. Generic INFO finding for unmatched open ports.

        Args:
            ip:          Host IPv4.
            port:        Open port number.
            service_map: Service metadata dict.
            banner_map:  Banner text dict.

        Returns:
            :class:`RiskFinding`, or ``None`` for truly benign ports.
        """
        banner = banner_map.get(port, "")
        svc    = service_map.get(port)

        # 1. Banner pattern matching (highest specificity)
        if banner:
            for pattern, risk, desc, rec in self._BANNER_RISK_PATTERNS:
                if self._re.search(pattern, banner, self._re.IGNORECASE):
                    return RiskFinding(
                        ip             = ip,
                        port           = port,
                        service_label  = (svc.name if svc else f"Port {port}"),
                        risk_level     = risk,
                        description    = f"{desc}  Banner: {banner[:120]}",
                        recommendation = rec,
                    )

        # 2. Port rule registry
        if port in RISK_RULES:
            label, risk_level, recommendation = RISK_RULES[port]

            # Escalate to CRITICAL if flagged in always-critical set
            if port in ALWAYS_CRITICAL_PORTS:
                risk_level = "CRITICAL"

            description = self._build_description(port, label, svc, banner)

            return RiskFinding(
                ip             = ip,
                port           = port,
                service_label  = label,
                risk_level     = risk_level,
                description    = description,
                recommendation = recommendation,
            )

        # 3. Always-critical port (no explicit rule but still critical)
        if port in ALWAYS_CRITICAL_PORTS:
            return RiskFinding(
                ip             = ip,
                port           = port,
                service_label  = f"Port {port}",
                risk_level     = "CRITICAL",
                description    = f"Port {port} is inherently critical when exposed.",
                recommendation = f"Block port {port} at the firewall immediately.",
            )

        # 4. No matching rule — skip (caller gets INFO implicitly)
        return None

    @staticmethod
    def _build_description(
        port:   int,
        label:  str,
        svc,
        banner: str,
    ) -> str:
        """
        Build a human-readable description string for a risk finding.

        Args:
            port:   Port number.
            label:  Service label from RISK_RULES.
            svc:    ServiceInfo object (or None).
            banner: Banner string (or empty).

        Returns:
            Descriptive finding string.
        """
        parts = [f"{label} (port {port}) is exposed."]

        if svc and svc.full_version:
            parts.append(f"Detected version: {svc.full_version}.")

        if banner:
            parts.append(f"Banner: {banner[:120]}.")

        return " ".join(parts)


# ---------------------------------------------------------------------------
# Global summary helpers
# ---------------------------------------------------------------------------

def build_risk_totals(summaries: List[HostRiskSummary]) -> Dict:
    """
    Aggregate risk counts across all host summaries.

    Args:
        summaries: List of :class:`HostRiskSummary` objects.

    Returns:
        Dict with total finding counts by severity.
    """
    totals = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for summary in summaries:
        totals["CRITICAL"] += summary.critical_count
        totals["HIGH"]     += summary.high_count
        totals["MEDIUM"]   += summary.medium_count
        totals["LOW"]      += summary.low_count
    return totals


# ---------------------------------------------------------------------------
# Convenience wrapper
# ---------------------------------------------------------------------------

def analyse_risks(
    ip:          str,
    open_ports:  List[int],
    service_map: Optional[Dict] = None,
    banner_map:  Optional[Dict] = None,
) -> HostRiskSummary:
    """
    Module-level convenience function for risk analysis.

    Args:
        ip:          Target IPv4.
        open_ports:  Open port list.
        service_map: Port-to-ServiceInfo mapping.
        banner_map:  Port-to-banner-string mapping.

    Returns:
        :class:`HostRiskSummary`.
    """
    engine = RiskEngine()
    return engine.analyse(ip, open_ports, service_map, banner_map)
