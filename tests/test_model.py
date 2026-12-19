"""Vérifie l'apprentissage réel, le contrat et la sérialisation du modèle."""
from copy import deepcopy
import json

import joblib
import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import IsolationForest

from src.anomaly_detector import AnomalyDetector, numeric_features
from src.config import FEATURE_COLUMNS, ModelSettings, Settings
from src.data_generator import generate_all
from src.data_loader import load_events
from src.feature_engineering import build_windows
from src.preprocessing import prepare_events


@pytest.fixture(scope="module")
def trained_model(tmp_path_factory):
    directory = tmp_path_factory.mktemp("model-data")
    generate_all(directory, seed=42)
    settings = Settings(model=ModelSettings(n_estimators=40))
    train = build_windows(prepare_events(load_events(directory / "train.json"), settings), settings)
    validation = build_windows(prepare_events(load_events(directory / "validation.json"), settings), settings)
    detector = AnomalyDetector().fit(train, validation, settings)
    return detector, train, validation, directory


def test_fit_uses_normal_train_and_separate_validation(trained_model):
    detector, train, validation, directory = trained_model
    for split in ("train", "validation"):
        labels = json.loads((directory / f"{split}.labels.json").read_text(encoding="utf-8"))
        assert not any(item["is_anomaly"] for item in labels["events"].values())
    assert train.window_end.max() < validation.window_start.min()
    assert detector.model.n_features_in_ == len(FEATURE_COLUMNS)
    validation_scores = -detector.model.score_samples(numeric_features(validation))
    expected = np.quantile(validation_scores, 1 - detector.settings.model.validation_fpr, method="higher")
    assert detector.threshold == expected
    assert (validation_scores > detector.threshold).mean() <= detector.settings.model.validation_fpr


def test_save_load_preserves_new_predictions(trained_model, tmp_path):
    detector, _, _, directory = trained_model
    unseen = build_windows(prepare_events(load_events(directory / "test.json")))
    before = detector.predict(unseen)
    destination = tmp_path / "models" / "detector.joblib"
    detector.save(destination)
    loaded = AnomalyDetector.load(destination)
    pd.testing.assert_frame_equal(before, loaded.predict(unseen))
    assert destination.with_suffix(".metadata.json").exists()
    assert loaded.metadata["training_windows"] == detector.metadata["training_windows"]


def test_labels_and_identifiers_are_excluded_from_fit(trained_model):
    detector, train, validation, _ = trained_model
    changed_train = train.copy()
    changed_validation = validation.copy()
    for frame in (changed_train, changed_validation):
        frame["label"] = np.arange(len(frame)) % 2
        frame["scenario_type"] = "HIGHLY_SUSPICIOUS"
        frame["eventID"] = "not-a-numeric-feature"
        frame["identity"] = "some-other-user"
    second = AnomalyDetector().fit(changed_train, changed_validation, detector.settings)
    np.testing.assert_array_equal(
        detector.predict(validation).anomaly_score,
        second.predict(changed_validation).anomaly_score,
    )
    assert second.threshold == detector.threshold
    assert list(second.model.feature_names_in_) == FEATURE_COLUMNS


@pytest.mark.parametrize("bad_value", [float("nan"), float("inf"), float("-inf"), -1, "invalid"])
def test_invalid_numeric_features_are_rejected(trained_model, bad_value):
    detector, train, _, _ = trained_model
    invalid = train.head(2).copy().astype({"event_count": object})
    invalid.loc[invalid.index[0], "event_count"] = bad_value
    with pytest.raises(ValueError):
        detector.predict(invalid)


def test_missing_features_and_unfitted_model(trained_model):
    detector, train, _, _ = trained_model
    with pytest.raises(ValueError, match="manquantes"):
        detector.predict(train.drop(columns=["failed_requests"]))
    with pytest.raises(ValueError, match="entraîné"):
        AnomalyDetector().predict(train)


def test_window_and_hours_contract_cannot_silently_change(trained_model):
    detector, _, _, _ = trained_model
    with pytest.raises(ValueError, match="prétraitement"):
        detector.assert_compatible(Settings(window_minutes=30))
    with pytest.raises(ValueError, match="prétraitement"):
        detector.assert_compatible(Settings(business_start_hour=9))


def test_empty_inference_has_stable_columns(trained_model):
    detector, train, _, _ = trained_model
    result = detector.predict(train.iloc[:0])
    assert result.empty
    assert list(result.columns) == ["window_id", "anomaly_score", "ml_anomaly", "threshold"]


def test_threshold_boundary_is_strict(trained_model):
    detector, train, _, _ = trained_model
    isolated = deepcopy(detector)
    sample = train.head(1)
    score = isolated.predict(sample).anomaly_score.iloc[0]
    isolated.threshold = float(score)
    assert not isolated.predict(sample).ml_anomaly.iloc[0]
    isolated.threshold = float(np.nextafter(score, -np.inf))
    assert isolated.predict(sample).ml_anomaly.iloc[0]


@pytest.mark.parametrize("partition,size", [("train", 0), ("train", 19), ("validation", 0), ("validation", 19)])
def test_too_small_training_sets_are_rejected(trained_model, partition, size):
    detector, train, validation, _ = trained_model
    if partition == "train":
        train = train.head(size)
    else:
        validation = validation.head(size)
    with pytest.raises(ValueError, match="20 fenêtres"):
        AnomalyDetector().fit(train, validation, detector.settings)


def test_duplicate_feature_columns_are_rejected():
    windows = pd.DataFrame([[1] * 8], columns=[*FEATURE_COLUMNS, "event_count"])
    with pytest.raises(ValueError, match="dupliquées"):
        numeric_features(windows)


def test_numeric_features_restore_order_without_mutating_input(trained_model):
    _, train, _, _ = trained_model
    reordered = train.loc[:, list(reversed(FEATURE_COLUMNS))].astype(str)
    reordered["label"] = "ignored"
    original = reordered.copy(deep=True)
    expected = train[FEATURE_COLUMNS].astype(float)
    pd.testing.assert_frame_equal(numeric_features(reordered), expected)
    pd.testing.assert_frame_equal(reordered, original)


def test_twenty_windows_are_sufficient_and_samples_are_capped(trained_model):
    detector, train, validation, _ = trained_model
    fitted = AnomalyDetector().fit(train.head(20), validation.head(20), detector.settings)
    assert fitted.model.max_samples_ == 20
    assert fitted.metadata["training_windows"] == fitted.metadata["validation_windows"] == 20
    assert len(fitted.predict(validation)) == len(validation)


def test_validation_changes_calibration_but_not_trained_forest(trained_model):
    detector, train, validation, _ = trained_model
    changed_validation = validation.copy(deep=True)
    changed_validation["event_count"] = 1_000_000
    original_train = train.copy(deep=True)
    original_validation = changed_validation.copy(deep=True)
    second = AnomalyDetector().fit(train, changed_validation, detector.settings)
    # Les scores des mêmes observations restent identiques : seuls les seuils changent.
    np.testing.assert_array_equal(detector.predict(validation).anomaly_score,
                                  second.predict(validation).anomaly_score)
    changed_scores = -second.model.score_samples(numeric_features(changed_validation))
    assert second.threshold == np.quantile(changed_scores, 0.98, method="higher")
    assert second.threshold != detector.threshold
    pd.testing.assert_frame_equal(train, original_train)
    pd.testing.assert_frame_equal(changed_validation, original_validation)


def test_identical_validation_scores_are_not_forced_to_be_anomalies(trained_model):
    detector, train, validation, _ = trained_model
    repeated = pd.concat([validation.head(1)] * 20, ignore_index=True)
    fitted = AnomalyDetector().fit(train, repeated, detector.settings)
    assert not fitted.predict(repeated).ml_anomaly.any()
    assert fitted.metadata["observed_validation_fpr"] == 0


@pytest.mark.parametrize("change", ["not_dict", "metadata_null", "missing_model", "settings_null", "bad_threshold", "unfitted"])
def test_incomplete_model_bundle_has_clear_error(trained_model, tmp_path, change):
    detector, _, _, _ = trained_model
    path = tmp_path / "invalid.joblib"
    detector.save(path)
    bundle = joblib.load(path)
    if change == "not_dict":
        bundle = []
    elif change == "metadata_null":
        bundle["metadata"] = None
    elif change == "missing_model":
        del bundle["model"]
    elif change == "settings_null":
        bundle["settings"] = None
    elif change == "bad_threshold":
        bundle["threshold"] = None
    else:
        bundle["model"] = IsolationForest()
    joblib.dump(bundle, path)
    with pytest.raises(ValueError, match="modèle|entraîné|valide"):
        AnomalyDetector.load(path)


@pytest.mark.parametrize("change,message", [
    ("version", "Version scikit-learn"),
    ("contract", "prétraitement"),
    ("feature_order", "caractéristiques"),
    ("infinite_threshold", "valide"),
])
def test_incompatible_saved_model_is_rejected(trained_model, tmp_path, change, message):
    detector, _, _, _ = trained_model
    path = tmp_path / "incompatible.joblib"
    detector.save(path)
    bundle = joblib.load(path)
    if change == "version":
        bundle["metadata"]["sklearn_version"] = "incompatible-version"
    elif change == "contract":
        bundle["settings"]["window_minutes"] = 30
    elif change == "feature_order":
        bundle["model"].feature_names_in_ = bundle["model"].feature_names_in_[::-1]
    else:
        bundle["threshold"] = np.inf
    joblib.dump(bundle, path)
    with pytest.raises(ValueError, match=message):
        AnomalyDetector.load(path)


def test_unfitted_model_cannot_be_saved(tmp_path):
    destination = tmp_path / "unfitted.joblib"
    with pytest.raises(ValueError, match="entraîné"):
        AnomalyDetector().save(destination)
    assert not destination.exists()
