"""Shared pytest fixtures for NetRecon."""
import os
import socket
import sys
import threading
from datetime import datetime, timedelta

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from analyzer.risk_engine import RiskEngine  # noqa: E402
from reports.reporter import ScanReport      # noqa: E402


@pytest.fixture()
def sample_report() -> ScanReport:
    """A small hand-built report using the real risk engine."""
    ip, ports = "192.168.56.20", [21, 23, 445, 3389]
    banners = {21: "220 (vsFTPd 3.0.3)"}
    rep = ScanReport("192.168.56.0/24", datetime.now() - timedelta(seconds=30))
    rep.end_time = datetime.now()
    rep.live_hosts = [{"ip": ip, "hostname": "lab-win", "mac": "", "vendor": "", "state": "up"}]
    rep.port_results = [{
        "ip": ip,
        "open_ports": [{"port": p, "protocol": "tcp", "state": "open",
                        "reason": "syn-ack", "service": "x"} for p in ports],
    }]
    rep.services = [{"ip": ip, "services": [
        {"port": 21, "protocol": "tcp", "state": "open", "name": "ftp",
         "product": "vsftpd", "version": "3.0.3", "extra_info": ""}]}]
    rep.os_results = [{"ip": ip, "os_name": "Windows Server 2016", "os_type": "general purpose",
                       "confidence": 90, "error": "", "all_matches": []}]
    rep.banners = [{"ip": ip, "port": 21, "protocol": "ftp",
                    "banner": banners[21], "tls": False, "error": ""}]
    rep.risk_summaries = [RiskEngine().analyse(ip, ports, {}, banners).to_dict()]
    return rep


@pytest.fixture()
def tcp_listener():
    """Factory: start a localhost TCP server that sends *banner* then closes."""
    servers = []

    def _start(banner: bytes = b""):
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(20)

        def loop():
            while True:
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                try:
                    if banner:
                        conn.sendall(banner)
                finally:
                    conn.close()

        threading.Thread(target=loop, daemon=True).start()
        servers.append(srv)
        return srv.getsockname()[1]

    yield _start
    for s in servers:
        s.close()
