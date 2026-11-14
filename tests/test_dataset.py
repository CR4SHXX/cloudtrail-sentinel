"""Invariants du protocole expérimental, vérifiés sur des logs régénérés."""
from collections import Counter
from datetime import datetime
import hashlib
import json

import pandas as pd
import pytest

from src.anomaly_detector import numeric_features
from src.config import FEATURE_COLUMNS
from src.data_generator import generate_all
from src.data_loader import load_events
from src.feature_engineering import build_windows
from src.preprocessing import prepare_events


@pytest.fixture(scope="module")
def generated(tmp_path_factory):
    directory = tmp_path_factory.mktemp("dataset-protocol")
    manifest = generate_all(directory, seed=42)
    return directory, manifest


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_generation_is_byte_reproducible(generated, tmp_path):
    directory, first = generated
    second = generate_all(tmp_path, seed=42)
    assert first == second
    expected_names = {path.name for path in directory.glob("*.json")}
    assert expected_names == {path.name for path in tmp_path.glob("*.json")}
    for name in expected_names:
        assert (directory / name).read_bytes() == (tmp_path / name).read_bytes()
    for name, stats in first["datasets"].items():
        assert stats["sha256"] == hashlib.sha256((directory / f"{name}.json").read_bytes()).hexdigest()
        assert stats["labels_sha256"] == hashlib.sha256((directory / f"{name}.labels.json").read_bytes()).hexdigest()


def test_event_ids_and_scenario_ids_are_disjoint_across_all_datasets(generated):
    directory, manifest = generated
    previous_events, previous_scenarios = set(), set()
    for name in manifest["datasets"]:
        records = read_json(directory / f"{name}.json")["Records"]
        labels = read_json(directory / f"{name}.labels.json")
        event_ids = {event["eventID"] for event in records}
        scenario_ids = {item["scenario_id"] for item in labels["scenarios"]}
        assert len(event_ids) == len(records)
        assert len(scenario_ids) == len(labels["scenarios"])
        assert event_ids.isdisjoint(previous_events)
        assert scenario_ids.isdisjoint(previous_scenarios)
        previous_events.update(event_ids)
        previous_scenarios.update(scenario_ids)


def test_partitions_are_chronological_with_no_date_overlap(generated):
    directory, _ = generated
    previous_end = None
    for name, expected_days in (("train", 14), ("validation", 5), ("test", 5)):
        records = read_json(directory / f"{name}.json")["Records"]
        timestamps = [datetime.fromisoformat(event["eventTime"]) for event in records]
        assert timestamps == sorted(timestamps)
        assert all(item.utcoffset().total_seconds() == 0 for item in timestamps)
        assert len({item.date() for item in timestamps}) == expected_days
        if previous_end is not None:
            assert previous_end.date() < timestamps[0].date()
        previous_end = timestamps[-1]


def test_labels_are_external_exhaustive_and_match_episode_identity(generated):
    directory, manifest = generated
    forbidden = {"label", "is_anomaly", "scenario_id", "scenario_type"}
    for name in manifest["datasets"]:
        records = read_json(directory / f"{name}.json")["Records"]
        labels = read_json(directory / f"{name}.labels.json")
        assert set(labels["events"]) == {event["eventID"] for event in records}
        episodes = {item["scenario_id"]: item for item in labels["scenarios"]}
        for event in records:
            assert forbidden.isdisjoint(event)
            label = labels["events"][event["eventID"]]
            episode = episodes[label["scenario_id"]]
            assert type(label["is_anomaly"]) is bool
            assert label["is_anomaly"] == episode["is_anomaly"]
            assert label["scenario_type"] == episode["scenario_type"]
            assert event["userIdentity"]["arn"] == episode["identity"]
            timestamp = pd.Timestamp(event["eventTime"])
            start, end = pd.Timestamp(episode["start"]), pd.Timestamp(episode["end"])
            assert start <= timestamp <= end
            assert timestamp.floor("15min") == start.floor("15min")


def test_train_and_validation_normal_with_hard_negative_cases(generated):
    directory, _ = generated
    for name in ("train", "validation", "test"):
        labels = read_json(directory / f"{name}.labels.json")
        scenarios = labels["scenarios"]
        for scenario_type in ("authorized_admin", "authorized_ip_rotation", "normal_peak"):
            hard_normals = [item for item in scenarios if item["scenario_type"] == scenario_type]
            assert hard_normals
            assert all(item["is_anomaly"] is False for item in hard_normals)
        if name in ("train", "validation"):
            assert all(item["is_anomaly"] is False for item in labels["events"].values())


def test_test_partition_has_ten_independent_repetitions_per_suspicious_family(generated):
    directory, _ = generated
    labels = read_json(directory / "test.labels.json")
    suspects = [item for item in labels["scenarios"] if item["is_anomaly"]]
    assert Counter(item["scenario_type"] for item in suspects) == {"A": 10, "B": 10, "C": 10}
    episode_lengths = Counter(item["scenario_id"] for item in labels["events"].values())
    for family in ("A", "B", "C"):
        counts = [episode_lengths[item["scenario_id"]] for item in suspects if item["scenario_type"] == family]
        assert min(counts) < max(counts)
    assert len({item["scenario_id"] for item in suspects}) == 30


def test_generated_logs_produce_only_whitelisted_model_features(generated):
    directory, _ = generated
    windows = build_windows(prepare_events(load_events(directory / "test.json")))
    matrix = numeric_features(windows)
    assert list(matrix.columns) == FEATURE_COLUMNS
    assert all(pd.api.types.is_numeric_dtype(dtype) for dtype in matrix.dtypes)
    assert not {"eventID", "event_id", "identity", "is_anomaly", "label", "scenario_id", "scenario_type"} & set(matrix)
    # Même des colonnes parasites ajoutées après l'agrégation restent exclues.
    with_labels = windows.assign(is_anomaly=True, scenario_id="forbidden", label=1)
    pd.testing.assert_frame_equal(matrix, numeric_features(with_labels))
