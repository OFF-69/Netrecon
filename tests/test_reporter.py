import csv
import json

from reports.reporter import ReportGenerator


def test_all_five_formats_generated(sample_report, tmp_path):
    out = ReportGenerator(sample_report, output_dir=str(tmp_path)).generate(["all"])
    assert set(out) == {"txt", "json", "csv", "html", "pdf"}
    for path in out.values():
        assert (tmp_path / path.split("/")[-1]).stat().st_size > 200


def test_json_structure_and_counts(sample_report, tmp_path):
    path = ReportGenerator(sample_report, output_dir=str(tmp_path)).generate(["json"])["json"]
    data = json.load(open(path))
    assert data["meta"]["target"] == "192.168.56.0/24"
    assert data["summary"]["live_hosts"] == 1
    assert data["summary"]["total_ports"] == 4
    assert data["summary"]["critical"] == 3      # 23, 445, 3389
    assert data["summary"]["high"] == 1          # 21


def test_csv_has_one_row_per_finding(sample_report, tmp_path):
    path = ReportGenerator(sample_report, output_dir=str(tmp_path)).generate(["csv"])["csv"]
    rows = list(csv.reader(open(path)))
    assert rows[0][0] == "IP" and "Risk Level" in rows[0]
    assert len(rows) - 1 == sample_report.total_findings


def test_html_and_txt_contain_findings_and_disclaimer(sample_report, tmp_path):
    out = ReportGenerator(sample_report, output_dir=str(tmp_path)).generate(["html", "txt"])
    html, txt = open(out["html"]).read(), open(out["txt"]).read()
    assert "192.168.56.20" in html and "CRITICAL" in html and "authorised" in html.lower()
    assert "Telnet" in txt and "DISCLAIMER" in txt


def test_pdf_is_valid_pdf(sample_report, tmp_path):
    path = ReportGenerator(sample_report, output_dir=str(tmp_path)).generate(["pdf"])["pdf"]
    assert open(path, "rb").read(5) == b"%PDF-"


def test_unknown_format_is_ignored(sample_report, tmp_path):
    assert ReportGenerator(sample_report, output_dir=str(tmp_path)).generate(["docx"]) == {}
