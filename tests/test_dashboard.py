import inspect
import json

import pytest

import dashboard.app as dash
from reports.reporter import ReportGenerator


@pytest.fixture()
def client(sample_report, tmp_path):
    path = ReportGenerator(sample_report, output_dir=str(tmp_path)).generate(["json"])["json"]
    dash.load_report(path)
    dash.app.config["TESTING"] = True
    return dash.app.test_client()


def test_index_renders(client):
    r = client.get("/")
    assert r.status_code == 200 and b"NetRecon Dashboard" in r.data


def test_chartjs_is_served_locally_not_from_cdn(client):
    assert b"cdn.jsdelivr" not in client.get("/").data
    assert client.get("/static/chart.umd.js").status_code == 200


@pytest.mark.parametrize("url", ["/api/summary", "/api/hosts", "/api/risks", "/api/ports"])
def test_api_endpoints_return_json(client, url):
    r = client.get(url)
    assert r.status_code == 200 and json.loads(r.data) is not None


def test_api_risks_flattened_with_ip(client):
    risks = json.loads(client.get("/api/risks").data)
    assert risks and all("ip" in f and "risk_level" in f for f in risks)


def test_start_dashboard_accepts_port_and_host():
    params = inspect.signature(dash.start_dashboard).parameters
    assert {"report_path", "port", "host"} <= set(params)


def test_default_bind_is_localhost():
    import config
    assert config.FLASK_HOST == "127.0.0.1"
