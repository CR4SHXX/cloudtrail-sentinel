"""Le tableau de bord et le CLI partagent les contrôles du test indépendant."""
from copy import deepcopy
import json

import pytest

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
