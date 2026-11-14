"""Évalue le test indépendant avec les deux moteurs et exporte les mesures."""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import platform
from pathlib import Path

import numpy as np
import pandas as pd

from src.anomaly_detector import AnomalyDetector
from src.config import DATA_DIR, MODEL_PATH, REPORTS_DIR, get_settings
from src.evaluation import evaluate_independent_test
from src.pipeline import csv_bytes


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _records(frame: pd.DataFrame) -> list[dict]:
    # pandas convertit NaT/NaN en null et conserve des nombres JSON valides.
    return json.loads(frame.to_json(orient="records", date_format="iso"))


def _write_summary(summary: dict, evaluation, output_dir: Path):
    lines = [
        "# Résultats expérimentaux calculés", "",
        "Généré par `python -m scripts.evaluate`. Aucun score ni verdict n'est saisi manuellement.", "",
        f"Test : **{summary['n_events']} événements IAM**, **{summary['n_windows']} fenêtres** "
        f"({summary['n_normal_windows']} normales, {summary['n_anomalous_windows']} suspectes), "
        f"{summary['n_identities']} identités. Fenêtres de {summary['window_minutes']} minutes en UTC.", "",
        "| Méthode | Précision | Rappel | F1 | FPR | TP | FP | TN | FN |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for metric in summary["metrics"]:
        fpr = "Non définie" if metric["fpr"] is None else f"{metric['fpr']:.2%}"
        lines.append(f"| {metric['method']} | {metric['precision']:.2%} | {metric['recall']:.2%} | "
                     f"{metric['f1']:.4f} | {fpr} | {metric['tp']} | {metric['fp']} | {metric['tn']} | {metric['fn']} |")
    lines += ["", f"Seuil Isolation Forest : **{summary['model_threshold']:.6f}**. "
              "Score = `-score_samples`, anomalie si score strictement supérieur au seuil. "
              "Le test n'est pas utilisé pour choisir ce seuil.", "", "## Résultats par scénario", "",
              "Le rappel ci-dessous porte sur les épisodes, et le tableau précédent sur les fenêtres.", "",
              "| Méthode | Scénario | Détectés / total | Manqués | Délai moyen des détectés |",
              "|---|---|---:|---:|---:|"]
    for item in summary["by_scenario"]:
        delay = item["mean_delay_seconds_detected"]
        delay_text = "Non défini" if delay is None else f"{delay / 60:.2f} min"
        lines.append(f"| {item['method']} | {item['scenario_type']} | {item['detected']} / {item['scenarios']} | {item['missed']} | {delay_text} |")
    lines += ["", "Délai estimé hors ligne : fin de la première fenêtre signalée moins début du scénario. "
              "Les scénarios manqués ont un délai absent. Livraison CloudTrail, ingestion et calcul exclus.",
              "", "## Erreurs observées", "",
              "| Méthode | Erreur | Type de scénario | Fenêtres |", "|---|---|---|---:|"]
    if not evaluation.errors.empty:
        errors = evaluation.errors.copy()
        errors["type"] = errors.scenario_types.map(lambda values: ", ".join(values))
        for (method, error, kind), group in errors.groupby(["method", "error_type", "type"]):
            lines.append(f"| {method} | {error} | {kind} | {len(group)} |")
    lines += ["", "Les opérations administratives autorisées et les changements d'IP peuvent satisfaire des règles de sécurité "
              "ou paraître rares dans la distribution apprise. Les variantes suspectes discrètes recouvrent les comportements "
              "normaux dans les sept compteurs. La sémantique des permissions et l'intention ne sont pas des features du modèle.",
              "", "Ces observations contextualisent les erreurs ; elles ne constituent pas une attribution causale du score Isolation Forest.",
              "", "## Reproductibilité et portée", "",
              f"Python {summary['environment']['python']} ; scikit-learn {summary['environment']['scikit-learn']}. "
              "Paramètres, versions et empreintes complètes : `evaluation.json` ; toutes les fenêtres : `predictions.csv` ; "
              "preuves et erreurs : `errors.csv` ; chronologie : `detection_delays.csv`.", "",
              "Ces résultats concernent uniquement des données synthétiques. Ils ne prouvent aucune performance en production AWS.", ""]
    (output_dir / "resultats.md").write_text("\n".join(lines), encoding="utf-8")


def run_evaluation(test_path=DATA_DIR / "test.json", labels_path=None,
                   model_path=MODEL_PATH, output_dir=REPORTS_DIR):
    test_path, model_path, output_dir = Path(test_path), Path(model_path), Path(output_dir)
    labels_path = Path(labels_path) if labels_path else test_path.with_suffix(".labels.json")
    detector = AnomalyDetector.load(model_path)
    settings = get_settings()
    analysis, evaluation, labels = evaluate_independent_test(test_path, labels_path, detector, settings)
    provenance = detector.metadata.get("provenance", {})
    test_hash = _sha256(test_path)
    by_scenario = []
    if not evaluation.delays.empty:
        for (method, scenario_type), group in evaluation.delays.groupby(["method", "scenario_type"], sort=True):
            delays = group.loc[group.detected, "delay_seconds"]
            by_scenario.append({
                "method": method, "scenario_type": scenario_type,
                "scenarios": len(group), "detected": int(group.detected.sum()),
                "missed": int((~group.detected).sum()), "recall": float(group.detected.mean()),
                "mean_delay_seconds_detected": float(delays.mean()) if len(delays) else None,
                "median_delay_seconds_detected": float(delays.median()) if len(delays) else None,
            })
    confusion = {
        row.method: {
            "labels": ["Normal", "Suspect"], "rows": "vérité terrain", "columns": "prédiction",
            "matrix": [[int(row.tn), int(row.fp)], [int(row.fn), int(row.tp)]],
        }
        for row in evaluation.metrics.itertuples(index=False)
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    for name, frame in {
        "metrics": evaluation.metrics, "detection_delays": evaluation.delays,
        "errors": evaluation.errors, "predictions": evaluation.labeled_results,
    }.items():
        (output_dir / f"{name}.csv").write_bytes(csv_bytes(frame))
    summary = {
        "dataset": labels.get("dataset", test_path.stem),
        "unit": "identité IAM x fenêtre UTC semi-ouverte",
        "window_minutes": settings.window_minutes,
        "n_events": len(analysis.events), "n_identities": analysis.events.identity.nunique(),
        "n_windows": len(analysis.windows),
        "n_anomalous_windows": int(evaluation.labeled_results.truth.sum()),
        "n_normal_windows": int((~evaluation.labeled_results.truth).sum()),
        "metrics": _records(evaluation.metrics), "by_scenario": by_scenario,
        "confusion_matrices": confusion,
        "configuration": settings.model_dump(), "model_threshold": detector.threshold,
        "provenance": {
            "test": {"file": test_path.name, "sha256": test_hash,
                     "start": analysis.events.timestamp.min().isoformat(), "end": analysis.events.timestamp.max().isoformat()},
            "labels": {"file": labels_path.name, "sha256": _sha256(labels_path)},
            "model": {"file": model_path.name, "sha256": _sha256(model_path)},
            "training": provenance,
        },
        "environment": {"python": platform.python_version(), **{
            package: importlib.metadata.version(package)
            for package in ("numpy", "pandas", "scikit-learn", "pydantic", "joblib", "streamlit")
        }},
        "limitations": [
            "Données synthétiques : les performances ne démontrent aucune efficacité sur une infrastructure AWS réelle.",
            "Délai hors ligne = fin de première fenêtre en alerte moins début du scénario ; fenêtres supposées closes.",
            "Délais de livraison CloudTrail, d'ingestion et de calcul exclus ; les scénarios manqués ont un délai absent (JSON null), jamais zéro seconde.",
            "Précision, rappel et F1 valent zéro si leur dénominateur est nul ; FPR non définie sans fenêtres normales.",
            "Le score d'anomalie n'est pas une probabilité de compromission.",
        ],
    }
    # Les valeurs numpy sont converties seulement ici ; les fichiers JSON
    # interdisent explicitement NaN afin de rester exploitables partout.
    def json_default(value):
        if isinstance(value, np.generic):
            return value.item()
        raise TypeError(f"Type JSON non pris en charge : {type(value).__name__}")
    (output_dir / "confusion_matrices.json").write_text(
        json.dumps(confusion, indent=2, ensure_ascii=False, allow_nan=False), encoding="utf-8")
    (output_dir / "evaluation.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False, allow_nan=False, default=json_default), encoding="utf-8")
    _write_summary(summary, evaluation, output_dir)
    return evaluation


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test", type=Path, default=DATA_DIR / "test.json")
    parser.add_argument("--labels", type=Path)
    parser.add_argument("--model", type=Path, default=MODEL_PATH)
    parser.add_argument("--output-dir", type=Path, default=REPORTS_DIR)
    args = parser.parse_args()
    evaluation = run_evaluation(args.test, args.labels, args.model, args.output_dir)
    print(evaluation.metrics.to_string(index=False))
    print(f"Résultats sauvegardés dans {args.output_dir.resolve()}")


if __name__ == "__main__":
    main()
