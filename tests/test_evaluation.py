"""Confusion connue, contrôle des labels et délais de fenêtres closes."""
import copy

import pandas as pd
import pytest

from src.evaluation import evaluate_results


def _sample(truth=(True, True, False, False), rule=(True, False, True, False), ml=(True, True, False, False)):
    rows, mapping, scenarios = [], {}, []
    base = pd.Timestamp("2026-03-01T10:00:00Z")
    for index, actual in enumerate(truth):
        start = base + pd.Timedelta(minutes=15 * index)
        event_id, scenario_id = f"event-{index}", f"scenario-{index}"
        scenario_type = "A" if actual else "normal"
        mapping[event_id] = {"is_anomaly": actual, "scenario_id": scenario_id, "scenario_type": scenario_type}
        scenarios.append({
            "scenario_id": scenario_id, "scenario_type": scenario_type, "is_anomaly": actual,
            "identity": "arn:aws:iam::123456789012:user/alice",
            "start": (start + pd.Timedelta(minutes=2)).isoformat(),
            "end": (start + pd.Timedelta(minutes=6)).isoformat(),
        })
        rows.append({
            "window_id": f"window-{index}", "identity": scenarios[-1]["identity"],
            "window_start": start, "window_end": start + pd.Timedelta(minutes=15),
            "event_ids": [event_id], "rule_anomaly": rule[index], "ml_anomaly": ml[index],
            "anomaly_score": 0.5 + index / 100,
        })
    return pd.DataFrame(rows), {"events": mapping, "scenarios": scenarios}


def test_known_confusion_and_metrics():
    results, labels = _sample()
    evaluation = evaluate_results(results, labels)
    rules = evaluation.metrics.set_index("method").loc["Règles"]
    assert [rules.tp, rules.fp, rules.tn, rules.fn] == [1, 1, 1, 1]
    assert rules.precision == rules.recall == rules.f1 == rules.fpr == 0.5
    ml = evaluation.metrics.set_index("method").loc["Isolation Forest"]
    assert [ml.tp, ml.fp, ml.tn, ml.fn] == [2, 0, 2, 0]
    assert ml.precision == ml.recall == ml.f1 == 1.0
    assert ml.fpr == 0.0
    assert set(evaluation.errors.error_type) == {"FP", "FN"}
    assert evaluation.labeled_results.truth.tolist() == [True, True, False, False]
    assert "truth" not in results  # aucune mutation de l'entrée


def test_delay_uses_window_end_not_last_event():
    results, labels = _sample()
    evaluation = evaluate_results(results, labels)
    detected = evaluation.delays[evaluation.delays.detected]
    assert (detected.delay_seconds == 13 * 60).all()
    missed = evaluation.delays[~evaluation.delays.detected]
    assert len(missed) == 1
    assert missed.delay_seconds.isna().all()
    assert missed.first_alert_at.isna().all()


def test_missing_label_is_not_silently_normal():
    results, labels = _sample()
    del labels["events"]["event-0"]
    # Le scénario sans événement est lui aussi invalide ; enlever celui-ci
    # permet de tester explicitement la couverture des événements analysés.
    labels["scenarios"] = labels["scenarios"][1:]
    with pytest.raises(ValueError, match="Labels manquants"):
        evaluate_results(results, labels)


@pytest.mark.parametrize("invalid", ["false", 0, None])
def test_ground_truth_requires_strict_boolean(invalid):
    results, labels = _sample()
    labels["events"]["event-0"]["is_anomaly"] = invalid
    with pytest.raises(ValueError, match="booléen JSON strict"):
        evaluate_results(results, labels)


def test_no_normal_windows_fpr_undefined():
    results, labels = _sample(truth=(True,), rule=(False,), ml=(True,))
    evaluation = evaluate_results(results, labels)
    assert evaluation.metrics.fpr.isna().all()
    assert evaluation.metrics.set_index("method").loc["Règles", "recall"] == 0


def test_no_anomalies_has_no_scenario_delay():
    results, labels = _sample(truth=(False,), rule=(False,), ml=(False,))
    evaluation = evaluate_results(results, labels)
    assert evaluation.delays.empty
    assert evaluation.metrics.recall.tolist() == [0.0, 0.0]


def test_window_truth_is_union_of_labels():
    results, labels = _sample(truth=(False, True), rule=(True, False), ml=(True, False))
    labels["scenarios"][1]["start"] = labels["scenarios"][0]["start"]
    labels["scenarios"][1]["end"] = labels["scenarios"][0]["end"]
    results.at[0, "event_ids"] = ["event-0", "event-1"]
    evaluation = evaluate_results(results.iloc[:1].copy(), labels)
    assert evaluation.labeled_results.truth.tolist() == [True]


def test_scenario_reference_consistency_is_checked():
    results, labels = _sample()
    labels["events"]["event-0"]["scenario_type"] = "normal"
    with pytest.raises(ValueError, match="incohérent"):
        evaluate_results(results, labels)


def test_scenario_requires_timezone():
    results, labels = _sample()
    labels["scenarios"][0]["start"] = "2026-03-01T10:02:00"
    with pytest.raises(ValueError, match="fuseau horaire"):
        evaluate_results(results, labels)


def test_missed_scenario_is_reported():
    results, labels = _sample(truth=(True,), rule=(False,), ml=(False,))
    evaluation = evaluate_results(results, labels)
    assert evaluation.delays.detected.tolist() == [False, False]
    assert evaluation.delays.delay_seconds.isna().all()


def test_duplicate_events_cannot_be_double_counted():
    results, labels = _sample()
    results.at[1, "event_ids"] = ["event-0"]
    with pytest.raises(ValueError, match="une fenêtre évaluée"):
        evaluate_results(results, labels)


def test_empty_evaluation_rejected():
    results, labels = _sample()
    with pytest.raises(ValueError, match="Aucune fenêtre"):
        evaluate_results(results.iloc[:0], labels)
