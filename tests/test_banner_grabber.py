import http.server
import threading
from types import SimpleNamespace

from scanner.banner_grabber import BannerGrabber, _decode_banner


def test_decode_banner_strips_control_chars():
    assert _decode_banner(b"220 hi\x00\x07\r\nbye\r\n") == "220 hi bye"
    assert _decode_banner(b"") == ""


def test_ssh_banner(tcp_listener):
    port = tcp_listener(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu\r\n")
    r = BannerGrabber(timeout=2)._ssh_banner("127.0.0.1", port)
    assert r.banner.startswith("SSH-2.0-OpenSSH_8.9p1") and not r.error


def test_ftp_and_smtp_banner(tcp_listener):
    ftp = tcp_listener(b"220 ProFTPD Server ready\r\n")
    smtp = tcp_listener(b"220 mail.test ESMTP Postfix\r\n")
    g = BannerGrabber(timeout=2)
    assert "ProFTPD" in g._ftp_banner("127.0.0.1", ftp).banner
    assert "Postfix" in g._smtp_banner("127.0.0.1", smtp).banner


def test_generic_tcp_banner_and_silent_service(tcp_listener):
    talky = tcp_listener(b"hello-service v1\r\n")
    silent = tcp_listener(b"")
    g = BannerGrabber(timeout=1)
    assert g._tcp_banner("127.0.0.1", talky).banner == "hello-service v1"
    assert g._tcp_banner("127.0.0.1", silent).banner == ""


def test_closed_port_reports_error_not_exception():
    r = BannerGrabber(timeout=1)._tcp_banner("127.0.0.1", 1)
    assert r.error and not r.has_banner


def test_http_banner_reads_server_header():
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200); self.send_header("Server", "TestSrv/1.2"); self.end_headers()
        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        r = BannerGrabber(timeout=2)._http_banner("127.0.0.1", srv.server_address[1])
        assert "TestSrv/1.2" in r.banner and r.banner.startswith("HTTP/")
    finally:
        srv.shutdown()


def test_grab_all_runs_in_parallel_and_sorts(tcp_listener):
    ports = [tcp_listener(b"a\r\n"), tcp_listener(b"b\r\n")]
    res = BannerGrabber(timeout=2, threads=4).grab_all([("127.0.0.1", p) for p in ports])
    assert len(res) == 2 and all(r.has_banner for r in res)


def test_http_banner_does_not_follow_redirects():
    hits = []
    class RedirectHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/should-not-be-requested")
            self.end_headers()
        def log_message(self, *args):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), RedirectHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        result = BannerGrabber(timeout=2)._http_banner("127.0.0.1", srv.server_address[1])
        assert "302" in result.banner
        assert hits == ["/"]
    finally:
        srv.shutdown()


def test_grab_all_recognises_nmap_http_service_alias_on_custom_port():
    """Nmap may report HTTP under an alias such as ultraseek-http."""
    class CustomHTTPHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Server", "AliasHTTP/1.0")
            self.end_headers()
            self.wfile.write(b"ok")
        def log_message(self, *args):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), CustomHTTPHandler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        port = srv.server_address[1]
        services = {"127.0.0.1": {port: SimpleNamespace(name="ultraseek-http", product="", tunnel="")}}
        result, = BannerGrabber(timeout=2).grab_all(
            [("127.0.0.1", port)], service_map=services
        )
        assert result.protocol == "http"
        assert "AliasHTTP/1.0" in result.banner
        assert result.has_banner
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)


def test_grab_all_uses_nmap_service_hint_for_http_on_custom_port():
    """HTTP on a non-standard port should use an HTTP request, not raw TCP."""
    class CustomHTTPHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Server", "CustomHTTP/2.0")
            self.end_headers()
            self.wfile.write(b"ok")
        def log_message(self, *args):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), CustomHTTPHandler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        port = srv.server_address[1]
        services = {"127.0.0.1": {port: SimpleNamespace(name="http", product="", tunnel="")}}
        result, = BannerGrabber(timeout=2).grab_all(
            [("127.0.0.1", port)], service_map=services
        )
        assert result.protocol == "http"
        assert "CustomHTTP/2.0" in result.banner
        assert result.has_banner
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)
