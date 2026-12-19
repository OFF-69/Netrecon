import pytest
from analyzer.risk_engine import RiskEngine, build_risk_totals


def levels(ports, banners=None):
    summary = RiskEngine().analyse("10.0.0.1", ports, {}, banners or {})
    return {f.port: f.risk_level for f in summary.findings}


@pytest.mark.parametrize("port", [23, 445, 3389, 3306, 6379, 27017])
def test_critical_ports(port):
    assert levels([port])[port] == "CRITICAL"


def test_ftp_high_http_medium_ssh_info():
    got = levels([21, 80, 22])
    assert got == {21: "HIGH", 80: "MEDIUM", 22: "INFO"}


def test_unknown_port_produces_no_finding():
    assert levels([54321]) == {}


def test_findings_sorted_most_severe_first():
    summary = RiskEngine().analyse("10.0.0.1", [22, 80, 21, 23])
    ranks = [f.severity_rank for f in summary.findings]
    assert ranks == sorted(ranks)
    assert summary.overall_risk == "CRITICAL"


def test_vsftpd_backdoor_version_only():
    assert levels([21], {21: "220 (vsFTPd 2.3.4)"})[21] == "CRITICAL"
    assert levels([21], {21: "220 (vsFTPd 3.0.3)"})[21] == "HIGH"   # plain FTP rule


def test_proftpd_mod_copy_range():
    assert "mod_copy" in RiskEngine().analyse(
        "h", [21], {}, {21: "220 ProFTPD 1.3.5 Server"}).findings[0].description
    # 1.3.5a is the fixed release -> falls back to the generic FTP rule
    assert "mod_copy" not in RiskEngine().analyse(
        "h", [21], {}, {21: "220 ProFTPD 1.3.5a Server"}).findings[0].description


def test_old_openssh_flagged_modern_not():
    assert levels([22], {22: "SSH-2.0-OpenSSH_4.3"})[22] == "HIGH"
    assert levels([22], {22: "SSH-2.0-OpenSSH_9.6"})[22] == "INFO"


def test_totals():
    s = [RiskEngine().analyse("a", [23, 21]), RiskEngine().analyse("b", [80])]
    assert build_risk_totals(s) == {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 1, "LOW": 0, "INFO": 0}


def test_every_rule_has_valid_level_and_text():
    from config import RISK_RULES
    for port, (label, level, rec) in RISK_RULES.items():
        assert level in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}, port
        assert label and rec, port
