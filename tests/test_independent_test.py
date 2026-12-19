"""Le tableau de bord et le CLI partagent les contrôles du test indépendant."""
from copy import deepcopy
import json

import pandas as pd
import pytest

from scripts.evaluate import run_evaluation
from scripts.train_model import train_model
from src.data_generator import generate_all
from src.evaluation import evaluate_independent_test


@pytest.fixture(scope="module")
def independent_context(tmp_path_factory):
    directory = tmp_path_factory.mktemp("independent-evaluation")
    generate_all(directory, seed=42)
    detector = train_model(directory / "train.json", directory / "validation.json",
                           directory / "model.joblib")
    return directory, detector


def test_real_future_test_is_accepted_and_evaluates_same_windows(independent_context):
    directory, detector = independent_context
    analysis, evaluation, labels = evaluate_independent_test(
        directory / "test.json", directory / "test.labels.json", detector)
    assert set(evaluation.metrics.method) == {"Règles", "Isolation Forest"}
    assert evaluation.metrics.n_windows.tolist() == [len(analysis.windows)] * 2
    assert evaluation.labeled_results.window_id.tolist() == analysis.results.window_id.tolist()
    assert set(labels["events"]) == set(analysis.events.event_id)
    assert int(evaluation.labeled_results.truth.sum()) == 30


@pytest.mark.parametrize("partition", ["train", "validation"])
def test_training_and_calibration_cannot_be_reused_as_test(independent_context, partition):
    directory, detector = independent_context
    with pytest.raises(ValueError, match="strictement postérieur|réutiliser"):
        evaluate_independent_test(directory / f"{partition}.json",
                                  directory / f"{partition}.labels.json", detector)


@pytest.mark.parametrize("change", ["missing", "extra"])
def test_sidecar_must_cover_exactly_the_test_file(independent_context, tmp_path, change):
    directory, detector = independent_context
    labels = json.loads((directory / "test.labels.json").read_text(encoding="utf-8"))
    first_id = next(iter(labels["events"]))
    if change == "missing":
        del labels["events"][first_id]
    else:
        labels["events"]["foreign-event-not-present-in-test"] = labels["events"][first_id].copy()
    destination = tmp_path / f"{change}.labels.json"
    destination.write_text(json.dumps(labels), encoding="utf-8")
    with pytest.raises(ValueError, match="couvrir exactement"):
        evaluate_independent_test(directory / "test.json", destination, detector)


def test_missing_sidecar_file_is_explicit(independent_context, tmp_path):
    directory, detector = independent_context
    with pytest.raises(FileNotFoundError):
        evaluate_independent_test(directory / "test.json", tmp_path / "absent.labels.json", detector)


@pytest.mark.parametrize("change", ["missing", "partial", "incomplete"])
def test_missing_or_incomplete_model_provenance_is_rejected(independent_context, change):
    directory, detector = independent_context
    altered = deepcopy(detector)
    if change == "missing":
        altered.metadata.pop("provenance")
    elif change == "partial":
        del altered.metadata["provenance"]["validation"]
    else:
        del altered.metadata["provenance"]["train"]["sha256"]
    with pytest.raises(ValueError, match="Provenance"):
        evaluate_independent_test(directory / "test.json", directory / "test.labels.json", altered)


@pytest.mark.parametrize("change", ["null", "partition_null"])
def test_malformed_provenance_has_explicit_error(independent_context, change):
    directory, detector = independent_context
    altered = deepcopy(detector)
    if change == "null":
        altered.metadata["provenance"] = None
    else:
        altered.metadata["provenance"]["train"] = None
    with pytest.raises(ValueError, match="Provenance"):
        evaluate_independent_test(directory / "test.json", directory / "test.labels.json", altered)


def test_null_label_mapping_has_explicit_error(independent_context, tmp_path):
    directory, detector = independent_context
    path = tmp_path / "invalid.labels.json"
    path.write_text(json.dumps({"events": None}), encoding="utf-8")
    with pytest.raises(ValueError, match="vérité terrain"):
        evaluate_independent_test(directory / "test.json", path, detector)


@pytest.mark.parametrize("boundary", ["start", "end"])
def test_scenario_dates_must_include_actual_events(independent_context, tmp_path, boundary):
    directory, detector = independent_context
    labels = json.loads((directory / "test.labels.json").read_text(encoding="utf-8"))
    scenario = next(item for item in labels["scenarios"] if item["is_anomaly"])
    # Le scénario reste dans la même fenêtre : le chevauchement seul ne suffit pas.
    scenario[boundary] = scenario["end" if boundary == "start" else "start"]
    path = tmp_path / "wrong-dates.labels.json"
    path.write_text(json.dumps(labels), encoding="utf-8")
    with pytest.raises(ValueError, match="hors des dates"):
        evaluate_independent_test(directory / "test.json", path, detector)


@pytest.mark.parametrize("dataset", ["test", "demo_normal", "demo_a"])
def test_exports_match_computed_results_and_use_valid_json(independent_context, tmp_path, dataset):
    directory, _ = independent_context
    output = tmp_path / "evaluation"
    result = run_evaluation(directory / f"{dataset}.json", model_path=directory / "model.joblib", output_dir=output)
    expected_files = {"metrics.csv", "predictions.csv", "errors.csv", "detection_delays.csv",
                      "evaluation.json", "confusion_matrices.json", "resultats.md"}
    assert {path.name for path in output.iterdir()} == expected_files
    def reject_constant(value):
        pytest.fail(f"Constante non JSON : {value}")
    summary = json.loads((output / "evaluation.json").read_text(encoding="utf-8"), parse_constant=reject_constant)
    confusion = json.loads((output / "confusion_matrices.json").read_text(encoding="utf-8"), parse_constant=reject_constant)
    assert summary["confusion_matrices"] == confusion
    for row in result.metrics.itertuples():
        assert confusion[row.method]["matrix"] == [[row.tn, row.fp], [row.fn, row.tp]]
    for name, frame in {"metrics": result.metrics, "predictions": result.labeled_results,
                        "errors": result.errors, "detection_delays": result.delays}.items():
        restored = pd.read_csv(output / f"{name}.csv")
        assert list(restored.columns) == list(frame.columns)
        assert len(restored) == len(frame)
    if dataset == "demo_a":
        assert all(metric["fpr"] is None for metric in summary["metrics"])
    if dataset == "demo_normal":
        assert summary["by_scenario"] == []
    delays = pd.read_csv(output / "detection_delays.csv")
    if not delays.empty:
        assert delays.loc[~delays.detected, "delay_seconds"].isna().all()
    for item in summary["by_scenario"]:
        assert item["detected"] + item["missed"] == item["scenarios"]
    assert "Délai estimé hors ligne" in (output / "resultats.md").read_text(encoding="utf-8")
