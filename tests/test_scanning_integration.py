"""Integration tests that run the real nmap binary against 127.0.0.1."""
import shutil

import pytest

from scanner.host_discovery import discover_hosts
from scanner.port_scanner import PortScanner

pytestmark = pytest.mark.skipif(shutil.which("nmap") is None, reason="nmap not installed")


def test_host_discovery_finds_localhost():
    hosts = discover_hosts(["127.0.0.1"], timeout=10, threads=2)
    assert [h.ip for h in hosts] == ["127.0.0.1"]


def test_port_scan_finds_open_port_and_serialises(tcp_listener):
    port = tcp_listener(b"SSH-2.0-test\r\n")
    scanner = PortScanner(ports=str(port), timeout=30, threads=2)
    (result,) = scanner.scan_hosts(["127.0.0.1"])
    assert port in result.open_port_numbers
    d = result.to_dict()                      # regression: scan_time was a str
    assert isinstance(d["scan_time_s"], float)
