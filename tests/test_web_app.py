"""Interface HTML locale : calculs réels, exports isolés et routes HTTP.

Les tests de service n'ouvrent aucun socket. Les tests dont le nom contient
``http`` démarrent un serveur temporaire sur 127.0.0.1, port attribué par l'OS.
"""
from __future__ import annotations

from html.parser import HTMLParser
import http.client
import io
import json
from threading import Thread
from urllib.parse import urlencode

import numpy as np
import pandas as pd
import pytest

from src.anomaly_detector import AnomalyDetector, numeric_features
from src.config import DATA_DIR, MODEL_PATH, ROOT, get_settings
from src.evaluation import evaluate_independent_test
from web_app import SentinelService, create_server


@pytest.fixture(scope="module")
def detector():
    return AnomalyDetector.load(MODEL_PATH)


@pytest.fixture
def service():
    return SentinelService()


def test_audit_survives_new_service_without_raw_identifiers(service):
    from src.audit import AUDIT_DIR
    from hashlib import sha256

    result = service.analyze_source((DATA_DIR / "demo_c.json").read_bytes(), "prive.json")
    SentinelService().demo("normal")
    path, = AUDIT_DIR.glob(f"*_{result['analysis_id']}.json")
    raw = path.read_text(encoding="utf-8")
    entry = json.loads(raw)
    assert entry["analysis_id"] == result["analysis_id"]
    assert entry["events"] == len(result["events"])
    assert len(entry["decisions"]) == len(result["results"])
    assert "prive.json" not in raw
    for decision, row in zip(entry["decisions"], result["results"]):
        assert row["identity"] not in raw
        assert decision["window_sha256"] == sha256(row["window_id"].encode()).hexdigest()
        for key in ("rule_ids", "ml_anomaly", "rule_anomaly", "threshold", "anomaly_score"):
            assert decision[key] == pytest.approx(row[key]) if isinstance(row[key], float) else decision[key] == row[key]


def test_port_cannot_be_shared():
    with create_server(0) as server:
        with pytest.raises(OSError), create_server(server.server_port):
            pass


@pytest.mark.parametrize("dataset", ["normal", "a", "b", "c"])
def test_html_service_demos_use_real_features_scores_and_proofs(service, detector, dataset):
    result = service.demo(dataset)
    windows = pd.DataFrame(result["results"])
    scores = -detector.model.score_samples(numeric_features(windows))
    np.testing.assert_allclose(windows.anomaly_score, scores)
    np.testing.assert_array_equal(windows.ml_anomaly, scores > detector.threshold)
    assert result["source"] == f"demo_{dataset}.json"
    assert result["summary"]["events"] == len(result["events"])
    assert result["summary"]["anomalies"] == int(windows.any_anomaly.sum())
    assert result["summary"]["alerts"] == len(result["alerts"])
    assert result["summary"]["identities"] == len({event["identity"] for event in result["events"]})
    known_ids = {event["event_id"] for event in result["events"]}
    assert known_ids == {event_id for window in result["results"] for event_id in window["event_ids"]}
    for window in result["results"]:
        assert window["rule_anomaly"] == bool(window["rule_alerts"])
        for alert in window["rule_alerts"]:
            assert set(alert["event_ids"]) <= set(window["event_ids"])
    assert not {"is_anomaly", "scenario_id", "scenario_type", "label"} & set(result["events"][0])


def test_html_service_json_upload_is_analyzed_and_exported(service):
    result = service.analyze_source((DATA_DIR / "demo_b.json").read_bytes(), "import.json")
    assert result["source"] == "import.json"
    exported = pd.read_csv(io.BytesIO(service.export("results", result["analysis_id"])))
    np.testing.assert_allclose(exported.anomaly_score, [row["anomaly_score"] for row in result["results"]])
    assert len(exported) == len(result["results"])
    events = pd.read_csv(io.BytesIO(service.export("events", result["analysis_id"], result["results"][0]["window_id"])))
    assert set(events.event_id) == set(result["results"][0]["event_ids"])


def test_html_service_previous_analysis_survives_new_tab_and_invalid_upload(service):
    first = service.demo("a")
    before = service.export("results", first["analysis_id"])
    second = service.demo("normal")
    assert first["analysis_id"] != second["analysis_id"]
    assert service.export("results", first["analysis_id"]) == before
    with pytest.raises(ValueError):
        service.analyze_source(b'{"Records":[{"eventTime":"invalid"}]}', "incorrect.json")
    assert service.export("results", first["analysis_id"]) == before


@pytest.mark.parametrize("payload", [b"", b"not-json", b'{"Records":[]}', b'{"Records":null}'])
def test_html_service_invalid_or_empty_upload_is_explicit(service, payload):
    with pytest.raises(ValueError):
        service.analyze_source(payload, "incorrect.json")


def test_html_service_unknown_demo_and_analysis_are_not_fallbacks(service):
    with pytest.raises(ValueError):
        service.demo("../../README.md")
    with pytest.raises(KeyError):
        service.export("results", "unknown-analysis")


def test_html_service_evaluation_matches_shared_independent_test(service, detector):
    from src.audit import AUDIT_DIR
    actual = service.evaluate()
    path, = AUDIT_DIR.glob(f"*_{actual['analysis_id']}.json")
    entry = json.loads(path.read_text(encoding="utf-8"))
    assert entry["metrics"] == actual["metrics"]
    assert len(entry["decisions"]) == actual["metrics"][0]["n_windows"]
    _, expected, _ = evaluate_independent_test(DATA_DIR / "test.json", DATA_DIR / "test.labels.json", detector)
    assert len(actual["metrics"]) == len(expected.metrics)
    for row in actual["metrics"]:
        reference = expected.metrics.set_index("method").loc[row["method"]]
        for name in ("precision", "recall", "f1", "fpr", "tp", "fp", "tn", "fn", "n_windows"):
            assert row[name] == pytest.approx(reference[name])
    assert len(actual["delays"]) == len(expected.delays)
    assert len(actual["errors"]) == len(expected.errors)
    assert all(row["delay_seconds"] is None for row in actual["delays"] if not row["detected"])


class AssetParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.assets = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag in {"script", "link", "img", "iframe"}:
            value = attributes.get("src") or attributes.get("href")
            if value:
                self.assets.append(value)


def test_html_assets_are_local_for_offline_operation():
    page = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    parser = AssetParser()
    parser.feed(page)
    assert parser.assets
    assert all(not asset.startswith(("http:", "https:", "//")) for asset in parser.assets)
    assert "CLOUD SECURITY / BEHAVIORAL ANALYTICS" not in page


@pytest.fixture(scope="module")
def http_server():
    service = SentinelService()
    server = create_server(port=0, service=service)
    server._test_service = service
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def request(server, method, path, body=None, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=30)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        connection.close()


def test_http_static_routes_status_and_initial_analysis(http_server):
    status, headers, payload = request(http_server, "GET", "/")
    assert status == 200 and "text/html" in headers["Content-Type"]
    assert b"CloudTrail Sentinel" in payload
    for path, content_type in (("/style.css", "text/css"), ("/app.js", "javascript")):
        status, headers, payload = request(http_server, "GET", path)
        assert status == 200 and content_type in headers["Content-Type"] and payload
    status, _, payload = request(http_server, "GET", "/api/status")
    assert status == 200
    assert json.loads(payload)["ready"] is True
    assert json.loads(payload)["window_minutes"] == get_settings().window_minutes
    status, _, payload = request(http_server, "GET", "/api/analysis")
    result = json.loads(payload)
    assert status == 200 and result["source"].startswith("demo_mixte_")
    assert len(result["results"]) == 24
    assert 0 < result["summary"]["anomalies"] < 24


def test_http_same_origin_demo_and_csv_download(http_server):
    origin = f"http://127.0.0.1:{http_server.server_port}"
    status, _, payload = request(http_server, "POST", "/api/demo", b'{"dataset":"a"}',
                                 {"Content-Type": "application/json", "Origin": origin})
    result = json.loads(payload)
    assert status == 200 and result["source"] == "demo_a.json"
    status, headers, payload = request(http_server, "GET", "/api/export/results?" + urlencode({"id": result["analysis_id"]}))
    assert status == 200 and "text/csv" in headers["Content-Type"]
    exported = pd.read_csv(io.BytesIO(payload))
    assert len(exported) == len(result["results"])
    np.testing.assert_allclose(exported.anomaly_score, [row["anomaly_score"] for row in result["results"]])


def test_http_invalid_upload_returns_error_without_losing_previous_export(http_server):
    status, _, payload = request(http_server, "POST", "/api/demo", b'{"dataset":"b"}', {"Content-Type": "application/json"})
    result = json.loads(payload)
    assert status == 200
    path = "/api/export/results?" + urlencode({"id": result["analysis_id"]})
    before = request(http_server, "GET", path)[2]
    status, _, payload = request(http_server, "POST", "/api/analyze?name=incorrect.json", b'{"Records":[]}', {"Content-Type": "application/json"})
    assert status == 400 and json.loads(payload)["error"]
    assert request(http_server, "GET", path)[2] == before


def test_http_json_upload_keeps_filename_and_real_results(http_server, detector):
    source = (DATA_DIR / "demo_c.json").read_bytes()
    status, _, payload = request(http_server, "POST", "/api/analyze?" + urlencode({"name": "mes evenements.json"}), source,
                                 {"Content-Type": "application/json"})
    result = json.loads(payload)
    assert status == 200 and result["source"] == "mes evenements.json"
    windows = pd.DataFrame(result["results"])
    np.testing.assert_allclose(windows.anomaly_score, -detector.model.score_samples(numeric_features(windows)))


def test_http_evaluation_is_json_with_absent_delay_for_missed_scenarios(http_server):
    status, _, payload = request(http_server, "GET", "/api/evaluation")
    result = json.loads(payload)
    assert status == 200 and {row["method"] for row in result["metrics"]} == {"Règles", "Isolation Forest"}
    missed = [row for row in result["delays"] if not row["detected"]]
    assert missed and all(row["delay_seconds"] is None and row["first_alert_at"] is None for row in missed)


@pytest.mark.parametrize("path", ["/../README.md", "/%2e%2e/README.md", "/web_app.py", "/api/export/results?id=missing"])
def test_http_unknown_or_private_paths_are_not_served(http_server, path):
    status, _, payload = request(http_server, "GET", path)
    assert status == 404
    assert b"class SentinelService" not in payload


def test_http_foreign_host_and_origin_are_rejected(http_server):
    status, _, _ = request(http_server, "GET", "/api/analysis", headers={"Host": "attacker.invalid"})
    assert status == 403
    status, _, _ = request(http_server, "POST", "/api/demo", b'{"dataset":"a"}',
                            {"Origin": "https://attacker.invalid", "Content-Type": "application/json"})
    assert status == 403


@pytest.mark.parametrize("payload", [b"{", b"[]", b'{"dataset":"unknown"}'])
def test_http_malformed_demo_request_returns_json_error(http_server, payload):
    status, _, content = request(http_server, "POST", "/api/demo", payload, {"Content-Type": "application/json"})
    assert status == 400 and isinstance(json.loads(content)["error"], str)


def test_http_oversized_upload_is_rejected_before_reading_body(http_server):
    status, _, payload = request(http_server, "POST", "/api/analyze?name=too-big.json", b"",
                                 {"Content-Type": "application/json", "Content-Length": str(10 * 1024 * 1024 + 1)})
    assert status == 413 and json.loads(payload)["error"]


def test_http_prepare_calls_local_preparation_service(http_server, monkeypatch):
    calls = []

    def prepare():
        calls.append(True)
        return {"ready": True, "window_minutes": get_settings().window_minutes}

    monkeypatch.setattr(http_server._test_service, "prepare", prepare)
    status, _, content = request(http_server, "POST", "/api/prepare", b"{}", {"Content-Type": "application/json"})
    assert status == 200 and json.loads(content)["ready"] is True
    assert calls == [True]


def test_http_generate_reuses_saved_model(http_server, monkeypatch):
    def reject_training(*args, **kwargs):
        pytest.fail("La génération ne doit jamais entraîner le modèle.")

    monkeypatch.setattr(AnomalyDetector, "fit", reject_training)
    before = MODEL_PATH.stat().st_mtime_ns, MODEL_PATH.read_bytes()
    demos = []
    for _ in range(2):
        status, _, content = request(http_server, "POST", "/api/generate", b"{}",
                                     {"Content-Type": "application/json"})
        assert status == 200
        demo = json.loads(content)
        assert len(demo["results"]) == 24
        assert 0 < demo["summary"]["anomalies"] < 24
        demos.append(demo)
    assert demos[0]["source"] != demos[1]["source"]
    assert demos[0]["results"] != demos[1]["results"]
    assert before == (MODEL_PATH.stat().st_mtime_ns, MODEL_PATH.read_bytes())
