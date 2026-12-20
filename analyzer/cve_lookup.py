"""
analyzer/cve_lookup.py — CVE Lookup & GeoIP Module
====================================================
Queries the NIST National Vulnerability Database (NVD) v2 API
for CVEs linked to detected services, and the ip-api.com endpoint
for GeoIP intelligence.

Optionally integrates with Shodan for broader host intelligence
when an API key is configured.

All network calls respect configurable timeouts and gracefully
degrade when external APIs are unreachable.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

import requests
from requests.exceptions import RequestException

from config import (
    CVE_MAX_RESULTS,
    CVE_MIN_CVSS,
    GEOIP_API_URL,
    GEOIP_TIMEOUT,
    NVD_API_URL,
    NVD_TIMEOUT,
    SHODAN_API_KEY,
    SHODAN_ENABLED,
)
from utils.helpers import setup_logger

logger = setup_logger(__name__)


# ---------------------------------------------------------------------------
# CVE Data Container
# ---------------------------------------------------------------------------

@dataclass
class CVEEntry:
    """A single CVE record returned by the NVD API."""

    cve_id:      str
    description: str
    cvss_v3:     float = 0.0
    cvss_v2:     float = 0.0
    severity:    str   = ""    # NONE | LOW | MEDIUM | HIGH | CRITICAL
    references:  List[str] = field(default_factory=list)
    published:   str  = ""

    @property
    def cvss_score(self) -> float:
        """Best available CVSS score (v3 preferred over v2)."""
        return self.cvss_v3 if self.cvss_v3 else self.cvss_v2

    def to_dict(self) -> Dict:
        """Serialise to plain dict."""
        return {
            "cve_id":      self.cve_id,
            "description": self.description,
            "cvss_v3":     self.cvss_v3,
            "cvss_v2":     self.cvss_v2,
            "cvss_score":  self.cvss_score,
            "severity":    self.severity,
            "published":   self.published,
            "references":  self.references[:3],   # cap at 3 refs
        }


# ---------------------------------------------------------------------------
# GeoIP Data Container
# ---------------------------------------------------------------------------

@dataclass
class GeoIPResult:
    """Geographic and network intelligence for an IP address."""

    ip:       str
    country:  str = ""
    region:   str = ""
    city:     str = ""
    isp:      str = ""
    org:      str = ""
    asn:      str = ""
    error:    str = ""

    def to_dict(self) -> Dict:
        """Serialise to plain dict."""
        return {
            "ip":      self.ip,
            "country": self.country,
            "region":  self.region,
            "city":    self.city,
            "isp":     self.isp,
            "org":     self.org,
            "asn":     self.asn,
        }

    @property
    def location_str(self) -> str:
        """Human-readable location: City, Region, Country."""
        parts = [p for p in [self.city, self.region, self.country] if p]
        return ", ".join(parts) if parts else "Unknown"


# ---------------------------------------------------------------------------
# Shodan Data Container
# ---------------------------------------------------------------------------

@dataclass
class ShodanResult:
    """Shodan host intelligence for an IP address."""

    ip:            str
    org:           str        = ""
    isp:           str        = ""
    hostnames:     List[str]  = field(default_factory=list)
    ports:         List[int]  = field(default_factory=list)
    country:       str        = ""
    vulns:         List[str]  = field(default_factory=list)   # CVE IDs
    tags:          List[str]  = field(default_factory=list)
    last_update:   str        = ""
    error:         str        = ""

    def to_dict(self) -> Dict:
        """Serialise to plain dict."""
        return {
            "ip":          self.ip,
            "org":         self.org,
            "isp":         self.isp,
            "hostnames":   self.hostnames,
            "ports":       self.ports,
            "country":     self.country,
            "vulns":       self.vulns,
            "tags":        self.tags,
            "last_update": self.last_update,
        }


# ---------------------------------------------------------------------------
# CVE Lookup
# ---------------------------------------------------------------------------

class CVELookup:
    """
    Queries the NIST NVD API v2 for CVEs matching a keyword search.

    NVD API rate limit: 5 requests per 30 seconds without an API key.
    We enforce a conservative 1-second inter-request sleep.

    Args:
        max_results: Maximum CVE records to return per query.
        min_cvss:    Minimum CVSS score threshold for filtering.
        timeout:     HTTP request timeout in seconds.
    """

    _LAST_CALL: float = 0.0          # class-level rate limiter
    _RATE_SLEEP: float = 1.0         # seconds between NVD calls

    def __init__(
        self,
        max_results: int   = CVE_MAX_RESULTS,
        min_cvss:    float = CVE_MIN_CVSS,
        timeout:     int   = NVD_TIMEOUT,
    ) -> None:
        self.max_results = max_results
        self.min_cvss    = min_cvss
        self.timeout     = timeout

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def lookup(self, keyword: str) -> List[CVEEntry]:
        """
        Search NVD for CVEs matching *keyword* (e.g. ``openssh 8.9``).

        Args:
            keyword: Product name + optional version string.

        Returns:
            List of :class:`CVEEntry` sorted by CVSS score descending.
        """
        if not keyword or not keyword.strip():
            return []

        logger.debug("CVE lookup: %r", keyword)
        self._rate_limit()

        params = {
            "keywordSearch": keyword.strip(),
            "resultsPerPage": min(self.max_results * 2, 20),   # fetch extra to filter
            "startIndex": 0,
        }

        try:
            resp = requests.get(
                NVD_API_URL,
                params  = params,
                timeout = self.timeout,
                headers = {"User-Agent": "NetRecon/2.0 (security-scanner)"},
            )
            resp.raise_for_status()
            data = resp.json()
        except RequestException as exc:
            logger.warning("NVD API error for %r: %s", keyword, exc)
            return []

        cves = self._parse_nvd_response(data)

        # Apply CVSS filter and cap results
        filtered = [c for c in cves if c.cvss_score >= self.min_cvss]
        filtered.sort(key=lambda c: c.cvss_score, reverse=True)
        return filtered[: self.max_results]

    def lookup_by_cpe(self, cpe_str: str) -> List[CVEEntry]:
        """
        Look up CVEs by CPE (Common Platform Enumeration) string.

        Args:
            cpe_str: CPE string e.g. ``cpe:2.3:a:openbsd:openssh:8.9:*:*:*:*:*:*:*``

        Returns:
            List of :class:`CVEEntry` sorted by CVSS score descending.
        """
        if not cpe_str:
            return []

        logger.debug("CVE CPE lookup: %r", cpe_str)
        self._rate_limit()

        params = {
            "cpeName":        cpe_str,
            "resultsPerPage": self.max_results,
        }

        try:
            resp = requests.get(
                NVD_API_URL,
                params  = params,
                timeout = self.timeout,
                headers = {"User-Agent": "NetRecon/2.0 (security-scanner)"},
            )
            resp.raise_for_status()
            data = resp.json()
        except RequestException as exc:
            logger.warning("NVD CPE lookup error for %r: %s", cpe_str, exc)
            return []

        cves = self._parse_nvd_response(data)
        cves.sort(key=lambda c: c.cvss_score, reverse=True)
        return cves[: self.max_results]

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    @classmethod
    def _rate_limit(cls) -> None:
        """Enforce inter-request delay to respect NVD rate limits."""
        elapsed = time.time() - cls._LAST_CALL
        if elapsed < cls._RATE_SLEEP:
            time.sleep(cls._RATE_SLEEP - elapsed)
        cls._LAST_CALL = time.time()

    @staticmethod
    def _parse_nvd_response(data: Dict) -> List[CVEEntry]:
        """
        Parse a raw NVD API v2 JSON response into :class:`CVEEntry` list.

        Args:
            data: Parsed JSON dict from NVD API.

        Returns:
            List of :class:`CVEEntry` objects.
        """
        entries: List[CVEEntry] = []
        vulnerabilities = data.get("vulnerabilities", [])

        for item in vulnerabilities:
            cve_data = item.get("cve", {})
            cve_id   = cve_data.get("id", "")

            # Description (prefer English)
            desc_list = cve_data.get("descriptions", [])
            description = ""
            for d in desc_list:
                if d.get("lang") == "en":
                    description = d.get("value", "")
                    break
            if not description and desc_list:
                description = desc_list[0].get("value", "")

            # CVSS scores
            cvss_v3 = 0.0
            cvss_v2 = 0.0
            severity = ""

            metrics = cve_data.get("metrics", {})
            # CVSSv3.1 / v3.0
            for key in ("cvssMetricV31", "cvssMetricV30"):
                v3_list = metrics.get(key, [])
                if v3_list:
                    cvss_data = v3_list[0].get("cvssData", {})
                    cvss_v3   = cvss_data.get("baseScore", 0.0)
                    severity  = cvss_data.get("baseSeverity", "")
                    break
            # CVSSv2
            v2_list = metrics.get("cvssMetricV2", [])
            if v2_list:
                cvss_v2 = v2_list[0].get("cvssData", {}).get("baseScore", 0.0)

            # References
            refs = [
                r.get("url", "") for r in cve_data.get("references", [])
                if r.get("url")
            ]

            published = cve_data.get("published", "")[:10]   # YYYY-MM-DD

            entries.append(CVEEntry(
                cve_id      = cve_id,
                description = description[:300],   # cap length
                cvss_v3     = cvss_v3,
                cvss_v2     = cvss_v2,
                severity    = severity,
                references  = refs[:5],
                published   = published,
            ))

        return entries


# ---------------------------------------------------------------------------
# GeoIP Lookup
# ---------------------------------------------------------------------------

class GeoIPLookup:
    """
    Queries ip-api.com (free, no key required) for geographic and
    network-operator information about an IP address.

    Args:
        timeout: HTTP request timeout.
    """

    def __init__(self, timeout: int = GEOIP_TIMEOUT) -> None:
        self.timeout = timeout

    def lookup(self, ip: str) -> GeoIPResult:
        """
        Fetch geographic and ISP data for *ip*.

        Args:
            ip: IPv4 address string.

        Returns:
            Populated :class:`GeoIPResult`.
        """
        logger.debug("GeoIP lookup: %s", ip)
        url = GEOIP_API_URL.format(ip=ip)

        try:
            resp = requests.get(url, timeout=self.timeout)
            resp.raise_for_status()
            data = resp.json()
        except RequestException as exc:
            logger.warning("GeoIP error for %s: %s", ip, exc)
            return GeoIPResult(ip=ip, error=str(exc))

        if data.get("status") != "success":
            msg = data.get("message", "Unknown error")
            return GeoIPResult(ip=ip, error=f"ip-api: {msg}")

        return GeoIPResult(
            ip      = ip,
            country = data.get("country", ""),
            region  = data.get("regionName", ""),
            city    = data.get("city", ""),
            isp     = data.get("isp", ""),
            org     = data.get("org", ""),
            asn     = data.get("as", ""),
        )

    def lookup_batch(self, ips: List[str]) -> Dict[str, GeoIPResult]:
        """
        Fetch GeoIP data for a list of IPs.

        Args:
            ips: List of IPv4 strings.

        Returns:
            Dict mapping each IP to its :class:`GeoIPResult`.
        """
        results = {}
        for ip in ips:
            results[ip] = self.lookup(ip)
            time.sleep(0.2)   # be polite to the free API
        return results


# ---------------------------------------------------------------------------
# Shodan Integration
# ---------------------------------------------------------------------------

class ShodanLookup:
    """
    Wraps the Shodan API client for host intelligence.

    Requires the ``shodan`` library and a valid API key in
    ``config.SHODAN_API_KEY`` (or the ``SHODAN_API_KEY`` env var).

    Args:
        api_key: Shodan API key string.
    """

    def __init__(self, api_key: str = SHODAN_API_KEY) -> None:
        self.api_key = api_key
        self._client = None

        if not api_key:
            logger.info("Shodan API key not set — Shodan integration disabled.")
            return

        try:
            import shodan  # lazy import — optional dependency
            self._client = shodan.Shodan(api_key)
            logger.info("Shodan integration enabled.")
        except ImportError:
            logger.warning("shodan library not installed; pip install shodan")

    @property
    def enabled(self) -> bool:
        """True if Shodan client is ready to use."""
        return self._client is not None

    def lookup(self, ip: str) -> ShodanResult:
        """
        Fetch Shodan host information for *ip*.

        Args:
            ip: IPv4 string to query.

        Returns:
            Populated :class:`ShodanResult`.
        """
        if not self.enabled:
            return ShodanResult(ip=ip, error="Shodan integration not configured.")

        logger.debug("Shodan lookup: %s", ip)
        try:
            data = self._client.host(ip)
            return ShodanResult(
                ip          = ip,
                org         = data.get("org", ""),
                isp         = data.get("isp", ""),
                hostnames   = data.get("hostnames", []),
                ports       = data.get("ports", []),
                country     = data.get("country_name", ""),
                vulns       = list(data.get("vulns", {}).keys()),
                tags        = data.get("tags", []),
                last_update = data.get("last_update", ""),
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("Shodan error for %s: %s", ip, exc)
            return ShodanResult(ip=ip, error=str(exc))


# ---------------------------------------------------------------------------
# Convenience wrappers
# ---------------------------------------------------------------------------

def lookup_cves(keyword: str, max_results: int = CVE_MAX_RESULTS) -> List[CVEEntry]:
    """
    Module-level CVE lookup convenience function.

    Args:
        keyword:     Search keyword string.
        max_results: Maximum CVEs to return.

    Returns:
        Sorted list of :class:`CVEEntry` objects.
    """
    return CVELookup(max_results=max_results).lookup(keyword)


def lookup_geoip(ip: str) -> GeoIPResult:
    """
    Module-level GeoIP lookup convenience function.

    Args:
        ip: IPv4 string.

    Returns:
        :class:`GeoIPResult`.
    """
    return GeoIPLookup().lookup(ip)


def lookup_shodan(ip: str) -> ShodanResult:
    """
    Module-level Shodan lookup convenience function.

    Args:
        ip: IPv4 string.

    Returns:
        :class:`ShodanResult`.
    """
    return ShodanLookup().lookup(ip)
