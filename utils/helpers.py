"""
utils/helpers.py — Shared Utility Functions
=============================================
Provides IP parsing, logging setup, progress display, timing helpers,
and safe-execution wrappers used across all NetRecon modules.

All functions are pure / side-effect-free unless explicitly documented.
"""

import csv
import ipaddress
import logging
import os
import socket
import sys
import time
from datetime import datetime
from typing import Generator, List, Optional

import colorama
from colorama import Fore, Style
from tabulate import tabulate

from config import LOG_FILE, LOG_FORMAT, LOG_DATE, LOG_LEVEL, LOGS_DIR

# Initialise colorama for cross-platform ANSI support
colorama.init(autoreset=True)


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

def setup_logger(name: str = "netrecon") -> logging.Logger:
    """
    Create (or retrieve) a named logger that writes to both the
    rotating log file and stdout simultaneously.

    Args:
        name: Logger name (use module __name__ for traceability).

    Returns:
        Configured :class:`logging.Logger` instance.
    """
    os.makedirs(LOGS_DIR, exist_ok=True)

    logger = logging.getLogger(name)
    if logger.handlers:
        # Avoid duplicate handlers if called multiple times
        return logger

    logger.setLevel(getattr(logging, LOG_LEVEL, logging.DEBUG))
    fmt = logging.Formatter(LOG_FORMAT, datefmt=LOG_DATE)

    # File handler — captures everything
    fh = logging.FileHandler(LOG_FILE, encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(fmt)

    # Stream handler — INFO and above to stdout
    sh = logging.StreamHandler(sys.stdout)
    sh.setLevel(logging.INFO)
    sh.setFormatter(fmt)

    logger.addHandler(fh)
    logger.addHandler(sh)
    return logger


# ---------------------------------------------------------------------------
# IP / Network Parsing
# ---------------------------------------------------------------------------

def expand_targets(target_str: str) -> List[str]:
    """
    Expand a target string into a flat list of IP address strings.

    Accepts:
        - Single IPv4:        ``192.168.1.1``
        - Comma-separated:    ``10.0.0.1,10.0.0.2``
        - CIDR range:         ``192.168.1.0/24``
        - Mixed:              ``10.0.0.1,192.168.1.0/24``

    Args:
        target_str: Raw target input from the CLI ``--target`` argument.

    Returns:
        Deduplicated, sorted list of IP address strings.

    Raises:
        ValueError: If any token is not a valid IP or CIDR.
    """
    ips: list[str] = []
    for token in target_str.split(","):
        token = token.strip()
        if not token:
            continue
        try:
            # Try as network (CIDR)
            network = ipaddress.IPv4Network(token, strict=False)
            ips.extend(str(h) for h in network.hosts())
        except ValueError:
            try:
                # Try as single host
                ips.append(str(ipaddress.IPv4Address(token)))
            except ValueError as exc:
                raise ValueError(f"Invalid target '{token}': {exc}") from exc

    # Deduplicate while preserving meaningful order
    seen: set[str] = set()
    unique: list[str] = []
    for ip in ips:
        if ip not in seen:
            seen.add(ip)
            unique.append(ip)
    return unique


def is_valid_ip(ip: str) -> bool:
    """Return True if *ip* is a valid IPv4 address string."""
    try:
        ipaddress.IPv4Address(ip)
        return True
    except ValueError:
        return False


def resolve_hostname(target: str) -> Optional[str]:
    """
    Attempt to resolve *target* to an IPv4 address string.

    Args:
        target: Hostname or IP string.

    Returns:
        Resolved IPv4 string, or ``None`` on failure.
    """
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        return None


def reverse_dns(ip: str) -> Optional[str]:
    """
    Perform a reverse DNS lookup for *ip*.

    Args:
        ip: IPv4 address string.

    Returns:
        Hostname string, or ``None`` if no PTR record exists.
    """
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror):
        return None


# ---------------------------------------------------------------------------
# Port / Range Helpers
# ---------------------------------------------------------------------------

def parse_port_range(port_str: str) -> List[int]:
    """
    Parse a port specification string into a sorted list of integers.

    Accepted formats:
        - Single: ``80``
        - Range:  ``1-1024``
        - Mixed:  ``22,80,443,8000-8100``

    Args:
        port_str: Raw port specification string.

    Returns:
        Sorted list of unique port integers in [1, 65535].

    Raises:
        ValueError: If any port is outside [1, 65535].
    """
    ports: set[int] = set()
    for token in port_str.split(","):
        token = token.strip()
        if "-" in token:
            start_s, end_s = token.split("-", 1)
            start, end = int(start_s), int(end_s)
            if not (1 <= start <= 65535 and 1 <= end <= 65535):
                raise ValueError(f"Port range {token} out of bounds.")
            ports.update(range(start, end + 1))
        else:
            port = int(token)
            if not (1 <= port <= 65535):
                raise ValueError(f"Port {port} out of bounds.")
            ports.add(port)
    return sorted(ports)


# ---------------------------------------------------------------------------
# Timing
# ---------------------------------------------------------------------------

class Timer:
    """
    Simple context-manager and standalone timer.

    Usage::

        with Timer() as t:
            do_work()
        print(t.elapsed_str)
    """

    def __init__(self) -> None:
        self._start: float = 0.0
        self._end: float = 0.0

    def __enter__(self) -> "Timer":
        self.start()
        return self

    def __exit__(self, *_) -> None:
        self.stop()

    def start(self) -> None:
        """Record the start timestamp."""
        self._start = time.perf_counter()

    def stop(self) -> None:
        """Record the stop timestamp."""
        self._end = time.perf_counter()

    @property
    def elapsed(self) -> float:
        """Elapsed seconds as a float."""
        end = self._end if self._end else time.perf_counter()
        return end - self._start

    @property
    def elapsed_str(self) -> str:
        """Human-readable elapsed time string."""
        secs = self.elapsed
        if secs < 60:
            return f"{secs:.2f}s"
        mins, secs = divmod(secs, 60)
        return f"{int(mins)}m {secs:.2f}s"


def now_str() -> str:
    """Return the current datetime as a display-formatted string."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ---------------------------------------------------------------------------
# Console Output Helpers
# ---------------------------------------------------------------------------

def print_banner(banner: str) -> None:
    """Print the ASCII art banner in cyan."""
    print(Fore.CYAN + banner + Style.RESET_ALL)


def print_section(title: str) -> None:
    """Print a bold yellow section separator."""
    sep = "─" * 60
    print(f"\n{Fore.YELLOW}{sep}")
    print(f"  {title}")
    print(f"{sep}{Style.RESET_ALL}")


def print_success(msg: str) -> None:
    """Print a green success message."""
    print(f"{Fore.GREEN}[✔] {msg}{Style.RESET_ALL}")


def print_warning(msg: str) -> None:
    """Print a yellow warning message."""
    print(f"{Fore.YELLOW}[!] {msg}{Style.RESET_ALL}")


def print_error(msg: str) -> None:
    """Print a red error message."""
    print(f"{Fore.RED}[✘] {msg}{Style.RESET_ALL}")


def print_info(msg: str) -> None:
    """Print a blue informational message."""
    print(f"{Fore.BLUE}[*] {msg}{Style.RESET_ALL}")


def print_finding(risk: str, msg: str) -> None:
    """
    Print a risk finding with colour-coded severity prefix.

    Args:
        risk: One of CRITICAL | HIGH | MEDIUM | LOW | INFO.
        msg:  Finding message.
    """
    colours = {
        "CRITICAL": Fore.RED,
        "HIGH":     Fore.LIGHTRED_EX,
        "MEDIUM":   Fore.YELLOW,
        "LOW":      Fore.CYAN,
        "INFO":     Fore.WHITE,
    }
    colour = colours.get(risk.upper(), Fore.WHITE)
    print(f"{colour}[{risk.upper():8s}] {msg}{Style.RESET_ALL}")


def print_table(headers: List[str], rows: List[list], title: str = "") -> None:
    """
    Print a formatted ASCII table to stdout.

    Args:
        headers: Column header labels.
        rows:    Data rows (list of lists).
        title:   Optional title printed above the table.
    """
    if title:
        print_section(title)
    print(tabulate(rows, headers=headers, tablefmt="rounded_outline"))


# ---------------------------------------------------------------------------
# Misc Utilities
# ---------------------------------------------------------------------------

def chunked(lst: list, size: int) -> Generator[list, None, None]:
    """
    Yield successive *size*-sized chunks from *lst*.

    Args:
        lst:  Source list.
        size: Chunk size.

    Yields:
        Successive sub-lists of length ≤ *size*.
    """
    for i in range(0, len(lst), size):
        yield lst[i : i + size]


def safe_str(val) -> str:
    """Return str(*val*) with None mapped to empty string."""
    return "" if val is None else str(val)


def truncate(s: str, max_len: int = 80) -> str:
    """Truncate *s* to *max_len* characters, appending '…' if trimmed."""
    return s if len(s) <= max_len else s[: max_len - 1] + "…"


def write_csv_rows(filepath: str, headers: List[str], rows: List[list]) -> None:
    """
    Write *rows* to a CSV file at *filepath*.

    Args:
        filepath: Destination file path.
        headers:  Column header row.
        rows:     Data rows.
    """
    with open(filepath, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(headers)
        writer.writerows(rows)
