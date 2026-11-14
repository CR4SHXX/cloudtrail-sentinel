"""Pipeline commun aux scripts et au dashboard ; aucune prédiction fictive."""
from dataclasses import dataclass
import json

import pandas as pd

from src.anomaly_detector import AnomalyDetector
from src.config import Settings, get_settings
from src.data_loader import load_events
from src.feature_engineering import build_windows
from src.preprocessing import prepare_events
from src.rule_engine import evaluate_rules


@dataclass
class AnalysisResult:
    events: pd.DataFrame
    windows: pd.DataFrame
    results: pd.DataFrame
    alerts: pd.DataFrame
    imported_count: int


def analyze(source, detector: AnomalyDetector, settings: Settings | None = None) -> AnalysisResult:
    settings = settings or get_settings()
    detector.assert_compatible(settings)
    records = load_events(source)
    if not records:
        raise ValueError("Le fichier ne contient aucun événement.")
    events = prepare_events(records, settings)
    if events.empty:
        raise ValueError("Aucun événement IAM (iam.amazonaws.com) dans ce fichier.")
    windows = build_windows(events, settings)
    rules = evaluate_rules(windows, events, settings)
    predictions = detector.predict(windows)
    results = windows.merge(rules, on="window_id", validate="one_to_one").merge(
        predictions, on="window_id", validate="one_to_one")
    results["any_anomaly"] = results["rule_anomaly"] | results["ml_anomaly"]
    alerts = []
    for row in results.to_dict("records"):
        for method, triggered in (("Règles", row["rule_anomaly"]), ("Isolation Forest", row["ml_anomaly"])):
            if triggered:
                alerts.append({
                    "alert_id": f"{row['window_id']}|{method}", "window_id": row["window_id"],
                    "identity": row["identity"], "window_start": row["window_start"],
                    "window_end": row["window_end"], "method": method,
                    "anomaly_score": row["anomaly_score"] if method == "Isolation Forest" else None,
                    "rule_ids": row["rule_ids"] if method == "Règles" else [],
                    "event_ids": row["event_ids"],
                })
    columns = ["alert_id", "window_id", "identity", "window_start", "window_end", "method",
               "anomaly_score", "rule_ids", "event_ids"]
    return AnalysisResult(events, windows, results, pd.DataFrame(alerts, columns=columns), len(records))


def csv_bytes(frame: pd.DataFrame) -> bytes:
    """CSV Excel UTF-8 ; listes JSON et cellules textuelles protégées des formules."""
    output = frame.copy()
    for column in output.columns:
        if output[column].dtype == object:
            output[column] = output[column].map(
                lambda v: json.dumps(v, ensure_ascii=False, default=str) if isinstance(v, (list, dict)) else v)
            output[column] = output[column].map(
                lambda v: "'" + v if isinstance(v, str) and v.lstrip().startswith(("=", "+", "-", "@")) else v)
    return output.to_csv(index=False).encode("utf-8-sig")
