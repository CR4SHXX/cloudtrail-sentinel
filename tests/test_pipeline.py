"""Scénarios réels du laboratoire : JSON -> deux moteurs -> preuves -> CSV."""
import io
import json

import numpy as np
import pandas as pd
import pytest

from src.anomaly_detector import AnomalyDetector, numeric_features
from src.config import FEATURE_COLUMNS, ModelSettings, Settings
from src.data_generator import generate_all
from src.data_loader import DataValidationError, load_events
from src.feature_engineering import build_windows
from src.pipeline import analyze, csv_bytes
from src.preprocessing import prepare_events


@pytest.fixture(scope="module")
def pipeline_context(tmp_path_factory):
    directory = tmp_path_factory.mktemp("pipeline-data")
    manifest = generate_all(directory, seed=42)
    settings = Settings(model=ModelSettings(n_estimators=40))
    train = build_windows(prepare_events(load_events(directory / "train.json"), settings), settings)
    validation = build_windows(prepare_events(load_events(directory / "validation.json"), settings), settings)
    model = AnomalyDetector().fit(train, validation, settings)
    return directory, model, settings, manifest


@pytest.mark.parametrize("demo", ["normal", "a", "b", "c"])
def test_demo_pipeline_uses_real_model_and_traceable_events(pipeline_context, demo):
    directory, model, settings, manifest = pipeline_context
    analysis = analyze(directory / f"demo_{demo}.json", model, settings)
    expected_count = manifest["datasets"][f"demo_{demo}"]["events"]
    assert analysis.imported_count == len(analysis.events) == expected_count
    assert len(analysis.results) == len(analysis.windows)
    assert not analysis.results.empty
    expected_scores = -model.model.score_samples(numeric_features(analysis.windows))
    np.testing.assert_allclose(analysis.results.anomaly_score.to_numpy(), expected_scores)
    np.testing.assert_array_equal(analysis.results.ml_anomaly, expected_scores > model.threshold)
    assert np.isfinite(analysis.results.anomaly_score).all()
    known_events = set(analysis.events.event_id)
    assert set(event for events in analysis.windows.event_ids for event in events) == known_events
    for alert in analysis.alerts.to_dict("records"):
        assert set(alert["event_ids"]) <= known_events
        window = analysis.results.loc[analysis.results.window_id == alert["window_id"]].iloc[0]
        assert window.rule_anomaly if alert["method"] == "Règles" else window.ml_anomaly
    for window in analysis.results.itertuples(index=False):
        assert window.rule_anomaly == bool(window.rule_alerts)
        assert window.rule_ids == [alert["rule_id"] for alert in window.rule_alerts]
        for alert in window.rule_alerts:
            assert alert["event_ids"]
            assert set(alert["event_ids"]) <= set(window.event_ids)
            evidence = analysis.events.set_index("event_id").loc[alert["event_ids"]]
            assert evidence.identity.eq(window.identity).all()
            assert (evidence.timestamp >= window.window_start).all()
            assert (evidence.timestamp < window.window_end).all()
    # Les labels restent consultables séparément mais ne sont pas dans le pipeline.
    assert not {"label", "scenario_type", "scenario_id", "is_anomaly"} & set(analysis.events.columns)
    assert not {"label", "scenario_type", "scenario_id", "is_anomaly"} & set(analysis.windows.columns)


def test_demo_contexts_show_real_behavioral_differences(pipeline_context):
    directory, model, settings, _ = pipeline_context
    results = {name: analyze(directory / f"demo_{name}.json", model, settings) for name in ("normal", "a", "b", "c")}
    normal = results["normal"].windows
    assert results["a"].windows.privilege_changes.max() > normal.privilege_changes.max()
    assert (results["b"].events.event_name == "CreateAccessKey").any()
    assert results["b"].windows.event_count.max() > normal.event_count.max()
    assert results["c"].windows.failed_requests.max() > normal.failed_requests.max()
    assert results["c"].windows.off_hours_events.sum() > normal.off_hours_events.sum()
    # Aucun verdict « parfait » imposé : scores et alertes proviennent des moteurs.
    assert len({float(result.results.anomaly_score.max()) for result in results.values()}) > 1


def test_pipeline_empty_and_invalid_input_are_explicit(pipeline_context):
    _, model, settings, _ = pipeline_context
    with pytest.raises(ValueError, match="aucun événement"):
        analyze({"Records": []}, model, settings)
    with pytest.raises(DataValidationError, match="vide"):
        analyze(b"", model, settings)
    with pytest.raises(DataValidationError):
        analyze({"Records": [{"eventTime": "bad-date"}]}, model, settings)


def test_non_iam_records_cannot_produce_spurious_windows(pipeline_context):
    directory, model, settings, _ = pipeline_context
    records = json.loads((directory / "demo_normal.json").read_text(encoding="utf-8"))["Records"]
    for record in records:
        record["eventSource"] = "s3.amazonaws.com"
    with pytest.raises(ValueError, match="Aucun événement IAM"):
        analyze(records, model, settings)


def test_mixed_sources_report_imported_and_analyzed_counts(pipeline_context):
    directory, model, settings, _ = pipeline_context
    records = json.loads((directory / "demo_normal.json").read_text(encoding="utf-8"))["Records"]
    non_iam = dict(records[0], eventID="non-iam-copy", eventSource="ec2.amazonaws.com")
    analysis = analyze([*records, non_iam], model, settings)
    assert analysis.imported_count == len(records) + 1
    assert len(analysis.events) == len(records)


def test_pipeline_rejects_incompatible_window(pipeline_context):
    directory, model, _, _ = pipeline_context
    with pytest.raises(ValueError, match="prétraitement"):
        analyze(directory / "demo_normal.json", model, Settings(window_minutes=30))


def test_result_and_alert_csv_roundtrip(pipeline_context):
    directory, model, settings, _ = pipeline_context
    analysis = analyze(directory / "demo_b.json", model, settings)
    for frame in (analysis.results, analysis.alerts):
        payload = csv_bytes(frame)
        assert payload.startswith(b"\xef\xbb\xbf")
        restored = pd.read_csv(io.BytesIO(payload))
        assert len(restored) == len(frame)
        assert list(restored.columns) == list(frame.columns)
        if not restored.empty:
            assert json.loads(restored.event_ids.iloc[0]) == frame.event_ids.iloc[0]
    assert len(analysis.results[FEATURE_COLUMNS].columns) == 7


def test_csv_sanitizes_external_text_formulas():
    source = pd.DataFrame({"identity": ["=1+1", " +2", "@SUM(A1)", "arn:aws:iam::123456789012:user/safe"], "event_ids": [["one"], [], [], []]})
    payload = csv_bytes(source)
    restored = pd.read_csv(io.BytesIO(payload), keep_default_na=False)
    assert restored.identity.iloc[0] == "'=1+1"
    assert restored.identity.iloc[1] == "' +2"
    assert restored.identity.iloc[2] == "'@SUM(A1)"
    assert restored.identity.iloc[3] == source.identity.iloc[3]


def test_pipeline_preserves_preparation_output(pipeline_context):
    directory, model, settings, _ = pipeline_context
    source = directory / "demo_normal.json"
    expected_events = prepare_events(load_events(source), settings)
    expected_windows = build_windows(expected_events, settings)
    result = analyze(source, model, settings)
    pd.testing.assert_frame_equal(result.events, expected_events)
    pd.testing.assert_frame_equal(result.windows, expected_windows)
    with pytest.raises(DataValidationError, match="JSON invalide"):
        analyze(b'{"Records": [}', model, settings)
