"""Parcours de soutenance avec la vraie application Streamlit et ses artefacts.

Exécuter ``python scripts/bootstrap.py`` avant ces tests sur un clone sans
artefacts. Les boutons ne sont pas simulés : AppTest exécute le pipeline Python
et contrôle son état ainsi que les tables réellement rendues.
"""
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from streamlit.testing.v1 import AppTest

from src.anomaly_detector import AnomalyDetector, numeric_features
from src.config import DATA_DIR, MODEL_PATH, ROOT


@pytest.fixture
def app():
    required = [MODEL_PATH, DATA_DIR / "demo_normal.json", DATA_DIR / "demo_a.json",
                DATA_DIR / "demo_b.json", DATA_DIR / "demo_c.json", DATA_DIR / "test.json",
                DATA_DIR / "test.labels.json"]
    assert all(Path(path).exists() for path in required), "Préparer le laboratoire : python scripts/bootstrap.py"
    application = AppTest.from_file(str(ROOT / "app.py"), default_timeout=30).run()
    assert not application.exception, [error.message for error in application.exception]
    return application


def navigate(application, page):
    application.sidebar.radio[0].set_value(page).run()
    assert not application.exception, [error.message for error in application.exception]
    return application


def test_five_pages_and_independent_evaluation_render(app):
    assert app.session_state["source_name"] == "demo_normal.json"
    assert len(app.metric) >= 4
    navigate(app, "Analyse des événements")
    assert app.dataframe and "Méthode" in app.dataframe[0].value.columns
    navigate(app, "Investigation des alertes")
    # Une source normale peut ne déclencher aucune alerte : l'analyste peut
    # volontairement retirer le filtre pour examiner les preuves normales.
    app.checkbox[0].uncheck().run()
    assert not app.exception
    assert app.selectbox
    navigate(app, "Évaluation des modèles")
    metrics = app.dataframe[0].value
    assert set(metrics.method) == {"Règles", "Isolation Forest"}
    assert {"precision", "recall", "f1", "fpr", "tn", "fp", "fn", "tp"} <= set(metrics.columns)
    assert ((metrics[["precision", "recall", "f1", "fpr"]] >= 0) &
            (metrics[["precision", "recall", "f1", "fpr"]] <= 1)).all().all()
    navigate(app, "Scénarios de démonstration")
    assert all(app.button(key=f"demo_{name}") for name in ("normal", "a", "b", "c"))
    navigate(app, "Dashboard")
    assert len(app.metric) >= 4


@pytest.mark.parametrize("demo", ["a", "b", "c", "normal"])
def test_demo_button_runs_real_inference_and_investigation(app, demo):
    navigate(app, "Scénarios de démonstration")
    app.button(key=f"demo_{demo}").click().run()
    assert not app.exception, [error.message for error in app.exception]
    assert app.session_state["source_name"] == f"demo_{demo}.json"
    assert any(f"SOURCE ACTIVE · demo_{demo}.json" in item.value for item in app.caption)
    result = app.session_state["analysis"]
    assert not result.events.empty and not result.windows.empty
    model = AnomalyDetector.load(MODEL_PATH)
    scores = -model.model.score_samples(numeric_features(result.windows))
    np.testing.assert_allclose(result.results.anomaly_score, scores)
    np.testing.assert_array_equal(result.results.ml_anomaly, scores > model.threshold)
    assert len(app.dataframe[0].value) == len(result.results) * 2

    navigate(app, "Investigation des alertes")
    app.checkbox[0].uncheck().run()
    assert not app.exception
    selected_id = app.selectbox[0].value
    row = result.results.set_index("window_id").loc[selected_id]
    event_tables = [element.value for element in app.dataframe
                    if "event_id" in element.value.columns]
    assert event_tables
    assert set(event_tables[-1].event_id) == set(row.event_ids)
    assert any(row.identity in element.value for element in app.code)


def test_rule_threshold_changes_reanalyze_active_source_without_stale_results(app):
    navigate(app, "Scénarios de démonstration")
    app.button(key="demo_a").click().run()
    assert not app.exception
    before = app.session_state["analysis"]
    assert any("R01" in ids for ids in before.results.rule_ids)
    before_scores = before.results.anomaly_score.copy()

    app.sidebar.number_input(key="privilege_changes").set_value(100).run()
    assert not app.exception
    after = app.session_state["analysis"]
    assert app.session_state["source_name"] == "demo_a.json"
    assert app.session_state["analysis_rules"]["privilege_changes"] == 100
    assert all("R01" not in ids for ids in after.results.rule_ids)
    # Les règles changent, le même modèle ML conserve ses scores.
    pd.testing.assert_series_equal(before_scores, after.results.anomaly_score)
    assert set(after.events.event_id) == set(before.events.event_id)


def test_replaced_model_stamp_refreshes_active_analysis(app):
    navigate(app, "Scénarios de démonstration")
    app.button(key="demo_a").click().run()
    assert not app.exception
    current_stamp = MODEL_PATH.stat().st_mtime_ns
    assert app.session_state["analysis_model_stamp"] == current_stamp
    source_ids = set(app.session_state["analysis"].events.event_id)

    # Simule une analyse réalisée avec une ancienne version du modèle sans
    # modifier l'artefact partagé par les autres tests et l'application locale.
    app.session_state["analysis_model_stamp"] = -1
    app.run()
    assert not app.exception, [error.message for error in app.exception]
    assert app.session_state["analysis_model_stamp"] == current_stamp
    assert app.session_state["source_name"] == "demo_a.json"
    updated = app.session_state["analysis"]
    assert set(updated.events.event_id) == source_ids
    current_model = AnomalyDetector.load(MODEL_PATH)
    expected_scores = -current_model.model.score_samples(numeric_features(updated.windows))
    np.testing.assert_allclose(updated.results.anomaly_score, expected_scores)
