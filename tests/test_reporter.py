import csv
import json
from pathlib import Path

from reports.reporter import ReportGenerator


def test_all_five_formats_generated(sample_report, tmp_path):
    out = ReportGenerator(sample_report, output_dir=str(tmp_path)).generate(["all"])
    assert set(out) == {"txt", "json", "csv", "html", "pdf"}
    for path in out.values():
        assert (tmp_path / Path(path).name).stat().st_size > 200


def test_json_structure_and_counts(sample_report, tmp_path):
    path = ReportGenerator(sample_report, output_dir=str(tmp_path)).generate(["json"])["json"]
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    assert data["meta"]["target"] == "192.168.56.0/24"
    assert data["summary"]["live_hosts"] == 1
    assert data["summary"]["total_ports"] == 4
    assert data["summary"]["critical"] == 3      # 23, 445, 3389
    assert data["summary"]["high"] == 1          # 21


def test_csv_has_one_row_per_finding(sample_report, tmp_path):
    path = ReportGenerator(sample_report, output_dir=str(tmp_path)).generate(["csv"])["csv"]
    with open(path, newline="", encoding="utf-8") as fh:
        rows = list(csv.reader(fh))
    assert rows[0][0] == "IP" and "Risk Level" in rows[0]
    assert len(rows) - 1 == sample_report.total_findings


def test_html_and_txt_contain_findings_and_disclaimer(sample_report, tmp_path):
    out = ReportGenerator(sample_report, output_dir=str(tmp_path)).generate(["html", "txt"])
    html = Path(out["html"]).read_text(encoding="utf-8")
    txt = Path(out["txt"]).read_text(encoding="utf-8")
    assert "192.168.56.20" in html and "CRITICAL" in html and "authorised" in html.lower()
    assert "Telnet" in txt and "DISCLAIMER" in txt


def test_pdf_is_valid_pdf(sample_report, tmp_path):
    path = ReportGenerator(sample_report, output_dir=str(tmp_path)).generate(["pdf"])["pdf"]
    assert Path(path).read_bytes()[:5] == b"%PDF-"


def test_unknown_format_is_ignored(sample_report, tmp_path):
    assert ReportGenerator(sample_report, output_dir=str(tmp_path)).generate(["docx"]) == {}


def test_html_escapes_untrusted_banner_and_service_values(sample_report, tmp_path):
    sample_report.banners[0]["banner"] = '<script>alert("x")</script>'
    sample_report.live_hosts[0]["hostname"] = '<img src=x onerror=alert(1)>'
    path = ReportGenerator(sample_report, output_dir=str(tmp_path)).generate(["html"])["html"]
    html_text = Path(path).read_text(encoding="utf-8")
    assert "<script>alert" not in html_text
    assert "&lt;script&gt;" in html_text
    assert "&lt;img" in html_text


def test_csv_neutralizes_formula_like_scan_values(sample_report, tmp_path):
    sample_report.live_hosts[0]["hostname"] = '=HYPERLINK("https://example.invalid")'
    path = ReportGenerator(sample_report, output_dir=str(tmp_path)).generate(["csv"])["csv"]
    with open(path, newline="", encoding="utf-8") as fh:
        rows = list(csv.reader(fh))
    assert rows[1][1].startswith("'=HYPERLINK(")
