"""Contrôle des partitions avant tout apprentissage ou écriture du modèle."""
import hashlib
import json

import pandas as pd
import pytest

from scripts.train_model import train_model
from src.anomaly_detector import AnomalyDetector


def _write_json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


@pytest.fixture
def partitions(tmp_path):
    # Vingt fenêtres par partition, sans créer de fichier de test.
    paths = []
    for name, date in (("train", "2026-01-01T08:00:00Z"), ("validation", "2026-02-01T08:00:00Z")):
        path = tmp_path / f"{name}.json"
        records = [
            {
                "eventID": f"{name}-{index}",
                "eventTime": (pd.Timestamp(date) + pd.Timedelta(minutes=15 * index)).isoformat(),
                "eventSource": "iam.amazonaws.com",
                "eventName": "GetUser",
                "sourceIPAddress": "192.0.2.1",
                "awsRegion": "us-east-1",
                "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/alice"},
            }
            for index in range(20)
        ]
        _write_json(path, {"Records": records})
        _write_json(path.with_suffix(".labels.json"), {
            "events": {event["eventID"]: {"is_anomaly": False} for event in records}
        })
        paths.append(path)
    return *paths, tmp_path / "model.joblib"


def test_training_needs_no_test_file_and_saves_provenance(partitions):
    train, validation, destination = partitions
    assert not (train.parent / "test.json").exists()
    detector = train_model(train, validation, destination)
    loaded = AnomalyDetector.load(destination)
    metadata = json.loads(destination.with_suffix(".metadata.json").read_text(encoding="utf-8"))
    assert metadata == loaded.metadata == detector.metadata
    assert loaded.threshold == detector.threshold
    assert metadata["training_windows"] == metadata["validation_windows"] == 20
    for name, path in (("train", train), ("validation", validation)):
        assert metadata["provenance"][name]["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
        assert metadata["provenance"][name]["events"] == 20
    assert set(metadata["provenance"]) == {"train", "validation"}


@pytest.mark.parametrize("partition", ["train", "validation"])
@pytest.mark.parametrize("label", [True, "false", 0, None])
def test_training_requires_strictly_normal_labels(partitions, partition, label):
    train, validation, destination = partitions
    path = (train if partition == "train" else validation).with_suffix(".labels.json")
    labels = json.loads(path.read_text(encoding="utf-8"))
    labels["events"][f"{partition}-0"]["is_anomaly"] = label
    _write_json(path, labels)
    # Un échec de validation ne doit pas remplacer un modèle déjà présent.
    destination.write_bytes(b"existing-model")
    with pytest.raises(ValueError, match="uniquement des comportements normaux"):
        train_model(train, validation, destination)
    assert destination.read_bytes() == b"existing-model"
    assert not destination.with_suffix(".metadata.json").exists()


@pytest.mark.parametrize("change", ["missing", "foreign"])
def test_training_requires_exact_label_coverage(partitions, change):
    train, validation, destination = partitions
    path = validation.with_suffix(".labels.json")
    labels = json.loads(path.read_text(encoding="utf-8"))
    if change == "missing":
        del labels["events"]["validation-0"]
    else:
        labels["events"]["foreign"] = {"is_anomaly": False}
    _write_json(path, labels)
    with pytest.raises(ValueError, match="incomplète ou étrangère"):
        train_model(train, validation, destination)
    assert not destination.exists()


@pytest.mark.parametrize("change", ["overlap", "shared_event", "reversed"])
def test_training_rejects_overlapping_or_reused_partitions(partitions, change):
    train, validation, destination = partitions
    if change == "reversed":
        train, validation = validation, train
    else:
        records = json.loads(validation.read_text(encoding="utf-8"))
        if change == "overlap":
            training = json.loads(train.read_text(encoding="utf-8"))
            records["Records"][0]["eventTime"] = training["Records"][-1]["eventTime"]
        else:
            records["Records"][0]["eventID"] = "train-0"
            labels_path = validation.with_suffix(".labels.json")
            labels = json.loads(labels_path.read_text(encoding="utf-8"))
            labels["events"]["train-0"] = labels["events"].pop("validation-0")
            _write_json(labels_path, labels)
        _write_json(validation, records)
    with pytest.raises(ValueError, match="chronologiquement séparés"):
        train_model(train, validation, destination)
    assert not destination.exists()


def test_training_rejects_empty_iam_partition(partitions):
    train, validation, destination = partitions
    records = json.loads(train.read_text(encoding="utf-8"))
    for event in records["Records"]:
        event["eventSource"] = "s3.amazonaws.com"
    _write_json(train, records)
    with pytest.raises(ValueError, match="IAM vide"):
        train_model(train, validation, destination)
    assert not destination.exists()


def test_training_requires_label_sidecar(partitions):
    train, validation, destination = partitions
    validation.with_suffix(".labels.json").unlink()
    with pytest.raises(FileNotFoundError):
        train_model(train, validation, destination)
    assert not destination.exists()
