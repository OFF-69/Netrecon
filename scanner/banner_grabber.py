"""
scanner/banner_grabber.py — Banner Grabbing Module
====================================================
Grabs service banners from open ports using protocol-aware probes.
Supports TCP raw, HTTP, FTP, SSH, SMTP, and generic fallback.

Banners reveal software versions and can confirm CVE applicability,
making them a key OSINT artefact in VAPT engagements.

Only use against authorised targets.
"""

from __future__ import annotations

import re
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import requests
from requests.exceptions import RequestException

from config import (
    BANNER_RECV_SIZE,
    BANNER_TIMEOUT,
    DEFAULT_THREADS,
    MAX_THREADS,
    HTTP_USER_AGENT,
)
from utils.helpers import setup_logger

logger = setup_logger(__name__)

# Suppress only the InsecureRequestWarning from urllib3
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# ---------------------------------------------------------------------------
# Data Container
# ---------------------------------------------------------------------------

@dataclass
class BannerResult:
    """
    Banner-grab result for one (host, port) combination.

    Attributes:
        ip:        Target IPv4 string.
        port:      Target port number.
        protocol:  Protocol used to grab the banner.
        banner:    Raw banner text (truncated to 512 chars).
        tls:       Whether TLS was detected.
        error:     Error message if grab failed.
    """

    ip:       str
    port:     int
    protocol: str  = "tcp"
    banner:   str  = ""
    tls:      bool = False
    error:    str  = ""

    @property
    def has_banner(self) -> bool:
        """True if a non-empty banner was retrieved."""
        return bool(self.banner)

    @property
    def truncated_banner(self) -> str:
        """Banner text capped at 256 chars for display."""
        return self.banner[:256] + ("…" if len(self.banner) > 256 else "")

    def to_dict(self) -> Dict:
        """Serialise to plain dict."""
        return {
            "ip":       self.ip,
            "port":     self.port,
            "protocol": self.protocol,
            "banner":   self.banner,
            "tls":      self.tls,
            "error":    self.error,
        }


# ---------------------------------------------------------------------------
# Protocol Probes
# ---------------------------------------------------------------------------

# Ports that expect a server-first response without sending data
LISTEN_ONLY_PORTS = {21, 22, 25, 110, 143, 220, 143, 465, 587, 993, 995}

# Ports to attempt HTTPS over TLS
TLS_PORTS = {443, 8443, 4443, 10443}

# HTTP ports (non-TLS)
HTTP_PORTS = {80, 8080, 8000, 8888, 8008, 3000, 5000, 4000, 9200}


class BannerGrabber:
    """
    Grabs service banners from a list of (host, port) targets using
    the most appropriate probe for each well-known service.

    Args:
        timeout: Per-connection timeout in seconds.
        threads: Worker threads for parallel grabbing.
    """

    def __init__(
        self,
        timeout: int = BANNER_TIMEOUT,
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

    def grab_all(
        self,
        targets: List[tuple[str, int]],
        service_map: Optional[Dict[str, Dict[int, Any]]] = None,
    ) -> List[BannerResult]:
        """
        Grab banners from a list of ``(ip, port)`` tuples in parallel.

        Args:
            targets: List of ``(ip, port)`` pairs to probe.

        Returns:
            List of :class:`BannerResult` objects.
        """
        logger.info("Banner grabbing started — %d target(s)", len(targets))

        results: List[BannerResult] = []
        service_map = service_map or {}

        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            future_map = {
                pool.submit(
                    self._grab,
                    ip,
                    port,
                    service_map.get(ip, {}).get(port),
                ): (ip, port)
                for ip, port in targets
            }
            for future in as_completed(future_map):
                ip, port = future_map[future]
                try:
                    result = future.result()
                    results.append(result)
                    if result.has_banner:
                        logger.debug(
                            "Banner: %s:%d [%s] %.80r…",
                            ip, port, result.protocol, result.banner,
                        )
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Banner grab error %s:%d: %s", ip, port, exc)
                    results.append(BannerResult(ip=ip, port=port, error=str(exc)))

        results.sort(key=lambda r: (r.ip, r.port))
        logger.info("Banner grabbing complete — %d result(s)", len(results))
        return results

    # ------------------------------------------------------------------
    # Dispatcher
    # ------------------------------------------------------------------

    def _grab(self, ip: str, port: int, service_hint: Any = None) -> BannerResult:
        """
        Dispatch to the correct protocol handler for *port*.

        Args:
            ip:   Target IPv4 string.
            port: Target port number.

        Returns:
            Populated :class:`BannerResult`.
        """
        # Prefer Nmap's service fingerprint over a port-number-only guess.
        # HTTP commonly runs on custom ports (for example 8765), so the
        # default-port list alone is not sufficient for protocol selection.
        service_name = str(_service_hint_value(service_hint, "name") or "").lower()
        product = str(_service_hint_value(service_hint, "product") or "").lower()
        tunnel = str(_service_hint_value(service_hint, "tunnel") or "").lower()

        is_https_name = "https" in service_name or service_name == "ssl/http"
        tls_http = (
            port in TLS_PORTS
            or tunnel in {"ssl", "tls"}
            or is_https_name
        )
        # Nmap may label a custom HTTP listener with a service alias such as
        # "ultraseek-http". Match the protocol token anywhere in the service
        # name rather than requiring the name to start with "http". Keep HTTPS
        # separate so a plain HTTP request is never sent to a TLS endpoint.
        plain_http = (
            port in HTTP_PORTS
            or ("http" in service_name and not is_https_name)
            or "httpd" in product
            or "http server" in product
        )
        if tls_http or plain_http:
            return self._http_banner(ip, port, tls=tls_http)
        if port == 21:
            return self._ftp_banner(ip, port)
        if port == 22:
            return self._ssh_banner(ip, port)
        if port in (25, 587, 465):
            return self._smtp_banner(ip, port)
        if port in (110, 995):
            return self._pop3_banner(ip, port)
        if port in (143, 993):
            return self._imap_banner(ip, port)
        return self._tcp_banner(ip, port)

    # ------------------------------------------------------------------
    # Protocol Handlers
    # ------------------------------------------------------------------

    def _tcp_banner(self, ip: str, port: int) -> BannerResult:
        """
        Generic TCP banner grab — send a newline and read the response.

        Args:
            ip:   Target IPv4 string.
            port: Target port number.

        Returns:
            :class:`BannerResult` with raw TCP banner.
        """
        try:
            with socket.create_connection((ip, port), timeout=self.timeout) as sock:
                # Many daemons send a banner immediately on connect
                sock.settimeout(self.timeout)
                raw = b""
                try:
                    raw = sock.recv(BANNER_RECV_SIZE)
                except socket.timeout:
                    pass

                if not raw:
                    # Attempt a minimal probe
                    sock.sendall(b"\r\n")
                    try:
                        raw = sock.recv(BANNER_RECV_SIZE)
                    except socket.timeout:
                        pass

                banner = _decode_banner(raw)
                return BannerResult(ip=ip, port=port, protocol="tcp", banner=banner)

        except (socket.timeout, ConnectionRefusedError, OSError) as exc:
            return BannerResult(ip=ip, port=port, error=str(exc))

    def _http_banner(self, ip: str, port: int, tls: bool = False) -> BannerResult:
        """
        HTTP(S) banner grab — reads ``Server``, ``X-Powered-By``,
        and other disclosure headers.

        Args:
            ip:   Target IPv4 string.
            port: Target port number.
            tls:  Whether to use HTTPS.

        Returns:
            :class:`BannerResult` containing server header info.
        """
        scheme = "https" if tls else "http"
        url    = f"{scheme}://{ip}:{port}/"
        try:
            resp = requests.get(
                url,
                timeout    = self.timeout,
                verify     = (not tls),   # HTTPS probes do not validate self-signed lab certs
                allow_redirects = False,  # never follow a redirect outside the supplied scope
                headers    = {"User-Agent": HTTP_USER_AGENT},
            )
            # Collect disclosure headers
            interesting = [
                "Server", "X-Powered-By", "X-Generator",
                "X-AspNet-Version", "X-AspNetMvc-Version",
                "Via", "X-Frame-Options",
            ]
            banner_parts = []
            for hdr in interesting:
                val = resp.headers.get(hdr)
                if val:
                    banner_parts.append(f"{hdr}: {val}")

            # Add HTTP status line
            banner_parts.insert(0, f"HTTP/{resp.raw.version / 10:.1f} {resp.status_code} {resp.reason}")

            banner = " | ".join(banner_parts)
            return BannerResult(
                ip=ip, port=port, protocol="http",
                banner=banner, tls=tls,
            )

        except RequestException as exc:
            return BannerResult(ip=ip, port=port, protocol="http", error=str(exc))

    def _ftp_banner(self, ip: str, port: int) -> BannerResult:
        """
        FTP banner grab — reads the 220 service-ready response.

        Args:
            ip:   Target IPv4 string.
            port: Target FTP port.

        Returns:
            :class:`BannerResult` with FTP greeting.
        """
        try:
            with socket.create_connection((ip, port), timeout=self.timeout) as sock:
                sock.settimeout(self.timeout)
                raw = sock.recv(BANNER_RECV_SIZE)
                banner = _decode_banner(raw)
                return BannerResult(ip=ip, port=port, protocol="ftp", banner=banner)
        except OSError as exc:
            return BannerResult(ip=ip, port=port, protocol="ftp", error=str(exc))

    def _ssh_banner(self, ip: str, port: int) -> BannerResult:
        """
        SSH banner grab — reads the protocol identification string.
        Example: ``SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6``

        Args:
            ip:   Target IPv4 string.
            port: Target SSH port (usually 22).

        Returns:
            :class:`BannerResult` with SSH identification string.
        """
        try:
            with socket.create_connection((ip, port), timeout=self.timeout) as sock:
                sock.settimeout(self.timeout)
                raw = sock.recv(BANNER_RECV_SIZE)
                banner = _decode_banner(raw).strip()
                # Confirm it looks like an SSH banner
                if not banner.startswith("SSH-"):
                    banner = f"[Non-standard SSH response] {banner}"
                return BannerResult(ip=ip, port=port, protocol="ssh", banner=banner)
        except OSError as exc:
            return BannerResult(ip=ip, port=port, protocol="ssh", error=str(exc))

    def _smtp_banner(self, ip: str, port: int) -> BannerResult:
        """
        SMTP banner grab — reads the 220 service greeting.

        Args:
            ip:   Target IPv4 string.
            port: Target SMTP port (25, 587, or 465).

        Returns:
            :class:`BannerResult` with SMTP greeting.
        """
        try:
            with socket.create_connection((ip, port), timeout=self.timeout) as sock:
                sock.settimeout(self.timeout)
                raw = sock.recv(BANNER_RECV_SIZE)
                banner = _decode_banner(raw).strip()
                return BannerResult(ip=ip, port=port, protocol="smtp", banner=banner)
        except OSError as exc:
            return BannerResult(ip=ip, port=port, protocol="smtp", error=str(exc))

    def _pop3_banner(self, ip: str, port: int) -> BannerResult:
        """
        POP3 banner grab — reads the ``+OK`` greeting.

        Args:
            ip:   Target IPv4 string.
            port: Target POP3 port (110 or 995).

        Returns:
            :class:`BannerResult` with POP3 greeting.
        """
        try:
            with socket.create_connection((ip, port), timeout=self.timeout) as sock:
                sock.settimeout(self.timeout)
                raw = sock.recv(BANNER_RECV_SIZE)
                return BannerResult(
                    ip=ip, port=port, protocol="pop3",
                    banner=_decode_banner(raw).strip(),
                )
        except OSError as exc:
            return BannerResult(ip=ip, port=port, protocol="pop3", error=str(exc))

    def _imap_banner(self, ip: str, port: int) -> BannerResult:
        """
        IMAP banner grab — reads the ``* OK`` capability greeting.

        Args:
            ip:   Target IPv4 string.
            port: Target IMAP port (143 or 993).

        Returns:
            :class:`BannerResult` with IMAP greeting.
        """
        try:
            with socket.create_connection((ip, port), timeout=self.timeout) as sock:
                sock.settimeout(self.timeout)
                raw = sock.recv(BANNER_RECV_SIZE)
                return BannerResult(
                    ip=ip, port=port, protocol="imap",
                    banner=_decode_banner(raw).strip(),
                )
        except OSError as exc:
            return BannerResult(ip=ip, port=port, protocol="imap", error=str(exc))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _service_hint_value(service_hint: Any, key: str) -> Any:
    """Read a service attribute from either a dataclass or a plain dict."""
    if isinstance(service_hint, dict):
        return service_hint.get(key)
    return getattr(service_hint, key, None) if service_hint is not None else None


def _decode_banner(raw: bytes) -> str:
    """
    Safely decode raw bytes to a printable ASCII/UTF-8 string.

    Args:
        raw: Raw bytes received from a socket.

    Returns:
        Decoded, sanitised string.
    """
    if not raw:
        return ""
    try:
        decoded = raw.decode("utf-8", errors="replace")
    except Exception:
        decoded = raw.decode("latin-1", errors="replace")

    # Strip non-printable control characters (keep newline as space)
    cleaned = re.sub(r"[\x00-\x08\x0b-\x0c\x0e-\x1f\x7f]", "", decoded)
    cleaned = cleaned.replace("\r\n", " ").replace("\n", " ").strip()
    return cleaned[:512]   # cap at 512 chars


# ---------------------------------------------------------------------------
# Convenience wrapper
# ---------------------------------------------------------------------------

def grab_banners(
    targets: List[tuple[str, int]],
    timeout: int = BANNER_TIMEOUT,
    threads: int = DEFAULT_THREADS,
    service_map: Optional[Dict[str, Dict[int, Any]]] = None,
) -> List[BannerResult]:
    """
    Module-level convenience function for banner grabbing.

    Args:
        targets: List of ``(ip, port)`` tuples.
        timeout: Per-connection timeout.
        threads: Worker thread count.

    Returns:
        List of :class:`BannerResult` objects.
    """
    grabber = BannerGrabber(timeout=timeout, threads=threads)
    return grabber.grab_all(targets, service_map=service_map)
