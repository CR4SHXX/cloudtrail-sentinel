"""Mesures réelles au niveau identité/fenêtre, jamais au niveau des événements.

La vérité terrain reste externe aux modèles. Le délai suppose la fermeture de
la fenêtre : il ne mesure ni l'ingestion CloudTrail ni un traitement temps réel.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd


METHODS = {"Règles": "rule_anomaly", "Isolation Forest": "ml_anomaly"}
METRIC_COLUMNS = ["method", "precision", "recall", "f1", "fpr", "tp", "fp", "tn", "fn", "n_windows"]
DELAY_COLUMNS = ["method", "scenario_id", "scenario_type", "identity", "start", "detected", "first_alert_at", "delay_seconds"]


@dataclass
class EvaluationResult:
    metrics: pd.DataFrame
    labeled_results: pd.DataFrame
    delays: pd.DataFrame
    errors: pd.DataFrame


def evaluate_independent_test(test_path, labels_path, detector, settings=None):
    """Même contrôle d'indépendance pour le CLI et l'interface, sans écriture."""
    from src.config import get_settings
    from src.data_loader import load_events
    from src.pipeline import analyze

    test_path, labels_path = Path(test_path), Path(labels_path)
    settings = settings or get_settings()
    analysis = analyze(test_path, detector, settings)
    provenance = detector.metadata.get("provenance", {})
    if not isinstance(provenance, dict) or not {"train", "validation"} <= provenance.keys():
        raise ValueError("Provenance train/validation absente : utilisez scripts.train_model.")
    test_hash = hashlib.sha256(test_path.read_bytes()).hexdigest()
    for partition in ("train", "validation"):
        reference = provenance[partition]
        if not isinstance(reference, dict) or not {"end", "sha256"} <= reference.keys():
            raise ValueError("Provenance d'entraînement incomplète.")
        end = _utc(reference["end"], f"Fin de {partition}")
        if analysis.events.timestamp.min() <= end:
            raise ValueError("Le test doit être strictement postérieur au train et à la validation.")
        if test_hash == reference["sha256"]:
            raise ValueError("Le test ne doit pas réutiliser un fichier d'entraînement/validation.")
    labels = json.loads(labels_path.read_text(encoding="utf-8"))
    expected_ids = {record["eventID"] for record in load_events(test_path)}
    if (not isinstance(labels, dict) or not isinstance(labels.get("events"), dict)
            or set(labels["events"]) != expected_ids):
        raise ValueError("La vérité terrain doit couvrir exactement les événements du fichier de test.")
    mapping, scenarios = _validate_labels(labels)
    # Le chevauchement scénario/fenêtre ne garantit pas que chaque événement
    # appartient aux dates annoncées. Ce contrôle utilise les traces réelles.
    for event in analysis.events.itertuples(index=False):
        scenario = scenarios[mapping[event.event_id]["scenario_id"]]
        if event.identity != scenario["identity"]:
            raise ValueError(f"Identité incohérente pour l'événement {event.event_id}.")
        if not scenario["start"] <= event.timestamp <= scenario["end"]:
            raise ValueError(f"Événement {event.event_id} hors des dates de son scénario.")
    return analysis, evaluate_results(analysis.results, labels), labels


def _utc(value: Any, description: str) -> pd.Timestamp:
    try:
        result = pd.Timestamp(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{description} : date invalide.") from exc
    if pd.isna(result) or result.tzinfo is None:
        raise ValueError(f"{description} : une date avec fuseau horaire est exigée.")
    return result.tz_convert("UTC")


def _validate_labels(labels: dict) -> tuple[dict, dict]:
    if not isinstance(labels, dict) or not isinstance(labels.get("events"), dict):
        raise ValueError("Vérité terrain invalide : dictionnaire events exigé.")
    if not isinstance(labels.get("scenarios"), list):
        raise ValueError("Vérité terrain invalide : liste scenarios exigée.")
    scenarios = {}
    for value in labels["scenarios"]:
        if not isinstance(value, dict):
            raise ValueError("Chaque scénario doit être un objet.")
        for key in ("scenario_id", "scenario_type", "identity"):
            if not isinstance(value.get(key), str) or not value[key]:
                raise ValueError(f"Scénario : champ {key} non vide exigé.")
        if type(value.get("is_anomaly")) is not bool:
            raise ValueError("Scénario : is_anomaly doit être un booléen JSON strict.")
        scenario_id = value["scenario_id"]
        if scenario_id in scenarios:
            raise ValueError(f"Identifiant de scénario dupliqué : {scenario_id}")
        scenario = value.copy()
        scenario["start"] = _utc(value.get("start"), f"Scénario {scenario_id}, start")
        scenario["end"] = _utc(value.get("end"), f"Scénario {scenario_id}, end")
        if scenario["end"] < scenario["start"]:
            raise ValueError(f"Fin antérieure au début du scénario {scenario_id}.")
        scenarios[scenario_id] = scenario
    mapping = labels["events"]
    seen_scenarios = set()
    for event_id, label in mapping.items():
        if not isinstance(event_id, str) or not event_id or not isinstance(label, dict):
            raise ValueError("Vérité terrain : eventID et objet de label exigés.")
        if type(label.get("is_anomaly")) is not bool:
            raise ValueError(f"Label {event_id} : is_anomaly doit être un booléen JSON strict.")
        scenario_id = label.get("scenario_id")
        if not isinstance(scenario_id, str) or scenario_id not in scenarios:
            raise ValueError(f"Label {event_id} : scénario absent ou inconnu.")
        scenario = scenarios[scenario_id]
        if label.get("scenario_type") != scenario["scenario_type"] or label["is_anomaly"] != scenario["is_anomaly"]:
            raise ValueError(f"Label {event_id} incohérent avec son scénario {scenario_id}.")
        seen_scenarios.add(scenario_id)
    if set(scenarios) != seen_scenarios:
        raise ValueError("Un scénario de vérité terrain ne possède aucun événement étiqueté.")
    return mapping, scenarios


def evaluate_results(results: pd.DataFrame, labels: dict) -> EvaluationResult:
    """Compare les deux détecteurs sur exactement les mêmes fenêtres.

    Un événement suspect suffit pour rendre sa fenêtre suspecte. Des labels
    manquants sont une erreur : ils ne deviennent jamais normaux par défaut.
    Les scénarios annotés hors du sous-ensemble évalué ne sont pas comptés dans
    les délais. Les appels CLI vérifient en plus la couverture du fichier entier.
    """
    if results.columns.duplicated().any():
        raise ValueError("Les colonnes d'évaluation ne doivent pas être dupliquées.")
    required = {"window_id", "identity", "window_start", "window_end", "event_ids", *METHODS.values()}
    missing_columns = required - set(results.columns)
    if missing_columns:
        raise ValueError(f"Colonnes d'évaluation manquantes : {', '.join(sorted(missing_columns))}")
    if results.empty:
        raise ValueError("Aucune fenêtre à évaluer.")
    if results["window_id"].duplicated().any():
        raise ValueError("Chaque window_id doit être unique.")
    mapping, scenarios = _validate_labels(labels)
    known_event_ids = set(mapping)
    labeled = results.copy()
    for column in METHODS.values():
        if any(not isinstance(value, (bool, np.bool_)) for value in labeled[column]):
            raise ValueError(f"Les prédictions {column} doivent être des booléens.")
    labeled["window_start"] = [_utc(v, "window_start") for v in labeled["window_start"]]
    labeled["window_end"] = [_utc(v, "window_end") for v in labeled["window_end"]]
    if (labeled["window_end"] <= labeled["window_start"]).any():
        raise ValueError("Une fenêtre doit se terminer après son début.")
    truths, scenario_lists = [], []
    seen_events = set()
    for row in labeled.itertuples(index=False):
        if not isinstance(row.event_ids, (list, tuple)) or not row.event_ids:
            raise ValueError("Chaque fenêtre doit référencer une liste event_ids non vide.")
        if any(not isinstance(event_id, str) or not event_id for event_id in row.event_ids):
            raise ValueError("Chaque eventID évalué doit être une chaîne non vide.")
        if len(set(row.event_ids)) != len(row.event_ids) or seen_events.intersection(row.event_ids):
            raise ValueError("Un événement ne peut appartenir qu'à une fenêtre évaluée.")
        seen_events.update(row.event_ids)
        missing = set(row.event_ids) - known_event_ids
        if missing:
            raise ValueError(f"Labels manquants pour {len(missing)} événement(s), dont {sorted(missing)[0]}.")
        associated = sorted({mapping[event_id]["scenario_id"] for event_id in row.event_ids})
        for scenario_id in associated:
            scenario = scenarios[scenario_id]
            if scenario["identity"] != row.identity:
                raise ValueError(f"Identité incohérente pour le scénario {scenario_id}.")
            if scenario["end"] < row.window_start or scenario["start"] >= row.window_end:
                raise ValueError(f"Fenêtre et dates incohérentes pour le scénario {scenario_id}.")
        truths.append(any(mapping[event_id]["is_anomaly"] for event_id in row.event_ids))
        scenario_lists.append(associated)
    labeled["truth"] = truths
    labeled["scenario_ids"] = scenario_lists
    labeled["scenario_types"] = [sorted({scenarios[s]["scenario_type"] for s in ids}) for ids in scenario_lists]

    metrics, errors, delays = [], [], []
    truth = labeled["truth"].to_numpy(dtype=bool)
    for method, column in METHODS.items():
        prediction = labeled[column].to_numpy(dtype=bool)
        tp = int((truth & prediction).sum())
        fp = int((~truth & prediction).sum())
        tn = int((~truth & ~prediction).sum())
        fn = int((truth & ~prediction).sum())
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        metrics.append({
            "method": method, "precision": precision, "recall": recall,
            "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
            "fpr": fp / (fp + tn) if fp + tn else None,
            "tp": tp, "fp": fp, "tn": tn, "fn": fn, "n_windows": len(labeled),
        })
        for index in np.flatnonzero(truth != prediction):
            error = labeled.iloc[index].to_dict()
            error.update(method=method, error_type="FN" if truth[index] else "FP", prediction=bool(prediction[index]))
            errors.append(error)
        delays.extend(_scenario_delays(labeled, scenarios, method, column))
    error_columns = list(labeled.columns) + ["method", "error_type", "prediction"]
    return EvaluationResult(
        pd.DataFrame(metrics, columns=METRIC_COLUMNS), labeled,
        pd.DataFrame(delays, columns=DELAY_COLUMNS),
        pd.DataFrame(errors, columns=error_columns),
    )


def _scenario_delays(labeled: pd.DataFrame, scenarios: dict, method: str, column: str) -> list[dict]:
    """Mesure les épisodes suspects vus, séparément des métriques par fenêtre."""
    delays = []
    for scenario_id, scenario in scenarios.items():
        if not scenario["is_anomaly"]:
            continue
        candidate = labeled[labeled["scenario_ids"].map(lambda values: scenario_id in values)]
        if candidate.empty:
            continue
        alerted = candidate[candidate[column]].sort_values("window_end")
        detected = not alerted.empty
        first = alerted.iloc[0].window_end if detected else pd.NaT
        delay = (first - scenario["start"]).total_seconds() if detected else None
        if delay is not None and delay < 0:
            raise ValueError(f"Alerte antérieure au début du scénario {scenario_id}.")
        delays.append({
            "method": method, "scenario_id": scenario_id, "scenario_type": scenario["scenario_type"],
            "identity": scenario["identity"], "start": scenario["start"],
            "detected": detected, "first_alert_at": first, "delay_seconds": delay,
        })
    return delays
