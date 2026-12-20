import subprocess
import sys

import pytest

import netrecon


def test_version_flag():
    out = subprocess.run([sys.executable, "netrecon.py", "--version"],
                         capture_output=True, text=True)
    assert out.returncode == 0 and "2.0.0" in out.stdout


def test_target_is_required():
    with pytest.raises(SystemExit):
        netrecon.build_parser().parse_args([])


def test_parser_defaults_and_options():
    a = netrecon.build_parser().parse_args(["-t", "10.0.0.1", "--depth", "quick", "--cve"])
    assert a.depth == "quick" and a.cve and not a.geoip and a.threads == 100


def test_invalid_target_returns_none_instead_of_crashing():
    a = netrecon.build_parser().parse_args(["-t", "definitely-not-an-ip"])
    assert netrecon.run_scan(a) is None


def test_host_timeout_is_separate_and_generous_by_default():
    """Regression: a 5 s nmap host timeout made version detection find 0 ports."""
    import config
    a = netrecon.build_parser().parse_args(["-t", "10.0.0.1"])
    assert a.timeout == config.DEFAULT_TIMEOUT
    assert a.host_timeout == config.DEFAULT_HOST_TIMEOUT >= 60
    from scanner.port_scanner import PortScanner
    assert PortScanner().timeout == config.DEFAULT_HOST_TIMEOUT


def test_cli_rejects_invalid_port_spec_before_scanning(capsys):
    args = netrecon.build_parser().parse_args(["-t", "127.0.0.1", "-p", "80 --script vuln"])
    assert netrecon.run_scan(args) is None
    assert "Invalid configuration" in capsys.readouterr().out


def test_cli_rejects_invalid_output_before_scanning(capsys):
    args = netrecon.build_parser().parse_args(["-t", "127.0.0.1", "--output", "docx"])
    assert netrecon.run_scan(args) is None
    assert "Unsupported output format" in capsys.readouterr().out


def test_cli_bounds_threads_and_timeouts():
    with pytest.raises(SystemExit):
        netrecon.build_parser().parse_args(["-t", "127.0.0.1", "--threads", "0"])
    with pytest.raises(SystemExit):
        netrecon.build_parser().parse_args(["-t", "127.0.0.1", "--timeout", "-1"])
