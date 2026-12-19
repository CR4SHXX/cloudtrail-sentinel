"""Entraînement sans accès au test ; les sidecars contrôlent la normalité des partitions."""
import argparse
import hashlib
import json
from pathlib import Path

from src.anomaly_detector import AnomalyDetector
from src.config import DATA_DIR, MODEL_PATH, get_settings
from src.data_loader import load_events
from src.feature_engineering import build_windows
from src.preprocessing import prepare_events


def train_model(train_path=DATA_DIR / "train.json", validation_path=DATA_DIR / "validation.json",
                model_path=MODEL_PATH) -> AnomalyDetector:
    settings = get_settings()
    frames = []
    provenance = {}
    ranges = []
    event_id_sets = []
    for name, path in (("train", Path(train_path)), ("validation", Path(validation_path))):
        records = load_events(path)
        labels_path = path.with_suffix(".labels.json")
        labels = json.loads(labels_path.read_text(encoding="utf-8"))
        mapping = labels["events"]
        if set(mapping) != {event["eventID"] for event in records}:
            raise ValueError(f"Vérité terrain incomplète ou étrangère : {labels_path.name}")
        if any(type(item.get("is_anomaly")) is not bool or item["is_anomaly"] for item in mapping.values()):
            raise ValueError(f"La partition {name} doit contenir uniquement des comportements normaux.")
        events = prepare_events(records, settings)
        if events.empty:
            raise ValueError(f"Partition {name} IAM vide.")
        frames.append(build_windows(events, settings))
        ranges.append((events.timestamp.min(), events.timestamp.max()))
        # Les mêmes utilisateurs peuvent réapparaître ; pas les mêmes événements.
        event_id_sets.append(set(events.event_id))
        provenance[name] = {"file": path.name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                            "events": len(records), "start": str(ranges[-1][0]), "end": str(ranges[-1][1])}
    if ranges[0][1] >= ranges[1][0] or event_id_sets[0] & event_id_sets[1]:
        raise ValueError("Train et validation doivent être chronologiquement séparés, sans événement partagé.")
    detector = AnomalyDetector().fit(frames[0], frames[1], settings)
    detector.metadata["provenance"] = provenance
    detector.save(model_path)
    return detector


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", type=Path, default=DATA_DIR / "train.json")
    parser.add_argument("--validation", type=Path, default=DATA_DIR / "validation.json")
    parser.add_argument("--model", type=Path, default=MODEL_PATH)
    args = parser.parse_args()
    detector = train_model(args.train, args.validation, args.model)
    print(json.dumps({"model": str(args.model), "threshold": detector.threshold,
                      "training_windows": detector.metadata["training_windows"],
                      "validation_fpr": detector.metadata["observed_validation_fpr"]}, indent=2))


if __name__ == "__main__":
    main()
