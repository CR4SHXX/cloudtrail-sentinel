"""Interface locale CloudTrail Sentinel ; toute détection provient du pipeline Python."""
from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from src.anomaly_detector import AnomalyDetector
from src.audit import log_analysis
from src.config import DATA_DIR, FEATURE_COLUMNS, MODEL_PATH, ROOT, RuleSettings, get_settings
from src.pipeline import analyze, csv_bytes
from src.rule_engine import RULE_DEFINITIONS

st.set_page_config(page_title="CloudTrail Sentinel", page_icon="🛡️", layout="wide")
st.markdown("""<style>
 .block-container{padding-top:2rem;max-width:1480px}
 [data-testid="stMetric"]{background:#141f33;border:1px solid #24334b;padding:18px;border-radius:12px}
 .sentinel-hero{border:1px solid #24334b;border-left:4px solid #13b8a6;border-radius:12px;padding:25px 28px;margin-bottom:24px;background:#101b2d}
 .sentinel-eyebrow{color:#41d9c6;font-size:12px;letter-spacing:2px;font-weight:700}
 .sentinel-hero h1{font-size:32px;margin:8px 0;color:#eef5ff}
 .sentinel-hero p{color:#adbed4;margin:0;line-height:1.6}
 div[data-testid="stSidebar"]{border-right:1px solid #24334b}
 </style>""", unsafe_allow_html=True)

PAGES = ["Dashboard", "Analyse des événements", "Investigation des alertes", "Évaluation des modèles", "Scénarios de démonstration"]
COLORS = {"Normale": "#13b8a6", "À investiguer": "#f3a950", "Règles": "#7da9ff", "Isolation Forest": "#41d9c6"}
FEATURE_NAMES = {
    "event_count": "Appels IAM", "unique_actions": "Actions distinctes", "failed_requests": "Appels échoués",
    "sensitive_actions": "Actions sensibles", "unique_source_ips": "IP distinctes",
    "off_hours_events": "Événements hors horaires", "privilege_changes": "Modifications de privilèges",
}


@st.cache_resource(show_spinner=False)
def load_detector(model_stamp: int):
    return AnomalyDetector.load(MODEL_PATH)


@st.cache_data(show_spinner=False, max_entries=12)
def cached_analysis(payload: bytes, rule_values: dict, model_stamp: int):
    settings = get_settings().model_copy(update={"rules": RuleSettings.model_validate(rule_values)})
    return analyze(payload, load_detector(model_stamp), settings)


def apply_source(payload: bytes, name: str, rules: dict, stamp: int):
    result = cached_analysis(payload, rules, stamp)
    log_analysis(result, "streamlit", rules)
    st.session_state["source_bytes"] = payload
    st.session_state["source_name"] = name
    st.session_state["analysis"] = result
    st.session_state["analysis_rules"] = rules
    st.session_state["analysis_model_stamp"] = stamp
    return result


def run_source(payload: bytes, name: str, rules: dict, stamp: int):
    try:
        with st.spinner("Validation des événements et calcul des deux moteurs…"):
            result = apply_source(payload, name, rules, stamp)
        st.session_state["analysis_notice"] = f"{name} : {len(result.events):,} événements IAM analysés dans {len(result.windows)} fenêtres."
        st.rerun()
    except (ValueError, OSError) as exc:
        st.error(str(exc))
        st.caption("L'analyse précédente reste identifiée par son nom de source ci-dessus.")


def chart_layout(fig):
    fig.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      margin=dict(l=10, r=10, t=30, b=10), legend_title_text="")
    return fig


def download_results(result):
    left, right = st.columns(2)
    left.download_button("↓ Exporter les résultats CSV", csv_bytes(result.results), "sentinel_resultats.csv", "text/csv", use_container_width=True)
    right.download_button("↓ Exporter les alertes CSV", csv_bytes(result.alerts), "sentinel_alertes.csv", "text/csv", use_container_width=True)


def result_table(result):
    rows = []
    for row in result.results.to_dict("records"):
        for method, flag in (("Règles", row["rule_anomaly"]), ("Isolation Forest", row["ml_anomaly"])):
            rows.append({
                "Date / heure UTC": row["window_start"], "Identité": row["identity"], "Méthode": method,
                "Score d'anomalie": row["anomaly_score"] if method == "Isolation Forest" else None,
                "Verdict": "À investiguer" if flag else "Normale", "Événements": row["event_count"],
                "Règles": ", ".join(row["rule_ids"]) if method == "Règles" else "",
                "Événements associés": ", ".join(row["event_ids"]),
            })
    return pd.DataFrame(rows)


def render_dashboard(result):
    st.subheader("Vue d'ensemble")
    st.caption("Les compteurs décrivent la source active. Une fenêtre peut produire une alerte par méthode.")
    columns = st.columns(4)
    columns[0].metric("Événements IAM", f"{len(result.events):,}")
    columns[1].metric("Identités analysées", result.events.identity.nunique())
    columns[2].metric("Fenêtres à investiguer", int(result.results.any_anomaly.sum()))
    columns[3].metric("Alertes des moteurs", len(result.alerts))
    if result.imported_count != len(result.events):
        st.info(f"{result.imported_count - len(result.events)} événements hors IAM ont été exclus du périmètre.")
    left, right = st.columns([2.1, 1])
    with left:
        st.markdown("#### Chronologie de l'activité")
        activity = result.windows.groupby("window_start", as_index=False).event_count.sum()
        fig = px.line(activity, x="window_start", y="event_count", markers=True,
                      labels={"window_start": "Début de fenêtre (UTC)", "event_count": "Appels IAM"}, color_discrete_sequence=["#41d9c6"])
        flagged = result.results[result.results.any_anomaly].groupby("window_start", as_index=False).event_count.sum()
        if len(flagged):
            fig.add_scatter(x=flagged.window_start, y=flagged.event_count, mode="markers", name="Fenêtres à investiguer",
                            marker=dict(color="#f3a950", size=10, symbol="diamond"))
        st.plotly_chart(chart_layout(fig), use_container_width=True)
    with right:
        st.markdown("#### Répartition des fenêtres")
        counts = pd.DataFrame({"Verdict": ["Normale", "À investiguer"],
                               "Fenêtres": [int((~result.results.any_anomaly).sum()), int(result.results.any_anomaly.sum())]})
        fig = px.pie(counts, values="Fenêtres", names="Verdict", hole=.68, color="Verdict", color_discrete_map=COLORS)
        st.plotly_chart(chart_layout(fig), use_container_width=True)
    st.markdown("#### Résultats des deux moteurs")
    summary = pd.DataFrame({"Méthode": ["Règles", "Isolation Forest"],
                            "Fenêtres signalées": [int(result.results.rule_anomaly.sum()), int(result.results.ml_anomaly.sum())],
                            "Fenêtres analysées": [len(result.windows)] * 2})
    st.dataframe(summary, hide_index=True, use_container_width=True)
    download_results(result)


def render_analysis(result, rules, stamp):
    st.subheader("Analyser des événements CloudTrail")
    left, right = st.columns([1.5, 1])
    with left:
        uploaded = st.file_uploader("Importer un JSON CloudTrail", type=["json"], help="Enveloppe Records ou tableau ; dates avec fuseau, identité et eventID uniques requis.")
        if st.button("Valider et analyser le fichier", type="primary", disabled=uploaded is None, use_container_width=True):
            run_source(uploaded.getvalue(), uploaded.name, rules, stamp)
            result = st.session_state["analysis"]
    with right:
        choice = st.selectbox("Jeu fourni", ["Activité normale", "Jeu de test indépendant"])
        if st.button("Charger et analyser ce jeu", use_container_width=True):
            filename = "demo_normal.json" if choice == "Activité normale" else "test.json"
            run_source((DATA_DIR / filename).read_bytes(), filename, rules, stamp)
            result = st.session_state["analysis"]
    st.caption(f"Résultats affichés : {st.session_state['source_name']} · heures UTC · fichiers invalides rejetés intégralement.")
    table = result_table(result)
    identities = st.multiselect("Filtrer les identités", sorted(table["Identité"].unique()))
    if identities:
        table = table[table["Identité"].isin(identities)]
    if st.checkbox("Afficher uniquement les anomalies"):
        table = table[table["Verdict"].eq("À investiguer")]
    st.dataframe(table, hide_index=True, use_container_width=True, height=430,
                 column_config={"Score d'anomalie": st.column_config.NumberColumn(format="%.4f")})
    st.caption("Le score concerne uniquement Isolation Forest. Il n'est pas une probabilité de compromission.")
    download_results(result)


def render_investigation(result, detector):
    st.subheader("Investigation d'une fenêtre")
    only_alerts = st.checkbox("Limiter aux fenêtres signalées", value=True)
    candidates = result.results[result.results.any_anomaly] if only_alerts else result.results
    if candidates.empty:
        st.info("Aucune alerte pour cette source. Décochez le filtre pour examiner une fenêtre normale.")
        return
    options = candidates.window_id.tolist()
    names = {row.window_id: f"{row.window_start:%d/%m %H:%M} UTC · {row.identity.split('/')[-1]} · {row.event_count} événements" for row in candidates.itertuples()}
    selected = st.selectbox("Fenêtre à examiner", options, format_func=names.get)
    row = candidates.set_index("window_id").loc[selected]
    events = result.events[result.events.event_id.isin(row.event_ids)]
    st.code(row.identity, language=None)
    st.caption(f"Période : {row.window_start} → {row.window_end} · fenêtre [début, fin[")
    left, right = st.columns(2)
    with left:
        st.markdown("#### Baseline par règles")
        (st.warning if row.rule_anomaly else st.success)("À investiguer" if row.rule_anomaly else "Aucune règle déclenchée")
        for alert in row.rule_alerts:
            with st.expander(f"{alert['rule_id']} · {alert['name']} · {alert['severity']}", expanded=False):
                st.write(alert["description"])
                st.code(alert["condition"], language=None)
                st.write("Observations :", alert["observed"])
                st.caption(f"{len(alert['event_ids'])} événements justificatifs")
                st.dataframe(pd.DataFrame({"event_id": alert["event_ids"]}), hide_index=True, use_container_width=True, height=160)
    with right:
        st.markdown("#### Isolation Forest")
        (st.warning if row.ml_anomaly else st.success)("À investiguer" if row.ml_anomaly else "Comportement statistiquement normal")
        st.metric("Score d'anomalie", f"{row.anomaly_score:.4f}")
        st.caption(f"Seuil normal de validation : {row.threshold:.4f} · anomalie si score > seuil.")
        st.write("IP observées : " + ", ".join(sorted(events.source_ip.unique())))
        st.write("Actions API : " + ", ".join(sorted(events.event_name.unique())))
    st.markdown("#### Caractéristiques observées")
    observations = pd.DataFrame({"Caractéristique": [FEATURE_NAMES[f] for f in FEATURE_COLUMNS],
                                  "Fenêtre observée": [int(row[f]) for f in FEATURE_COLUMNS],
                                  "Médiane train normal": [detector.metadata["normal_feature_medians"][f] for f in FEATURE_COLUMNS]})
    st.dataframe(observations, hide_index=True, use_container_width=True)
    st.caption("Ces observations contextualisent l'activité. Elles n'attribuent pas la décision du modèle à une cause unique.")
    fig = px.scatter(events, x="timestamp", y="event_name", color="source_ip", symbol="is_sensitive",
                     hover_data=["event_id", "error_code"], labels={"timestamp": "Heure UTC", "event_name": "Action API", "source_ip": "IP"})
    st.plotly_chart(chart_layout(fig), use_container_width=True)
    st.dataframe(events[["timestamp", "event_id", "event_name", "source_ip", "error_code"]], hide_index=True, use_container_width=True)
    with st.expander("Paramètres et identité des événements"):
        st.json(json.loads(events[["event_id", "request_parameters", "response_elements", "user_identity"]].to_json(orient="records")))
    st.download_button("↓ Exporter les événements de cette fenêtre", csv_bytes(events), "evenements_fenetre.csv", "text/csv")


@st.cache_data(show_spinner=False, max_entries=4)
def test_evaluation(stamp, test_stamp, labels_stamp, rules):
    from src.evaluation import evaluate_independent_test
    settings = get_settings().model_copy(update={"rules": RuleSettings.model_validate(rules)})
    analysis, evaluation, _ = evaluate_independent_test(
        DATA_DIR / "test.json", DATA_DIR / "test.labels.json", load_detector(stamp), settings)
    log_analysis(analysis, "streamlit_evaluation", rules, metrics=evaluation.metrics)
    return evaluation


def render_evaluation(rules, stamp):
    st.subheader("Évaluation sur le test indépendant")
    st.caption("Les deux méthodes utilisent les mêmes fenêtres du test et la même vérité terrain externe. Le test ne règle pas le seuil ML.")
    with st.spinner("Calcul des métriques sur les prédictions réelles…"):
        evaluation = test_evaluation(stamp, (DATA_DIR / "test.json").stat().st_mtime_ns,
                                     (DATA_DIR / "test.labels.json").stat().st_mtime_ns, rules)
    metrics = evaluation.metrics
    st.dataframe(metrics, hide_index=True, use_container_width=True,
                 column_config={key: st.column_config.NumberColumn(format="%.3f") for key in ["precision", "recall", "f1", "fpr"]})
    melted = metrics.melt(id_vars="method", value_vars=["precision", "recall", "f1", "fpr"], var_name="Métrique", value_name="Valeur")
    fig = px.bar(melted, x="Métrique", y="Valeur", color="method", barmode="group", range_y=[0, 1],
                 color_discrete_map=COLORS, labels={"method": "Méthode"})
    st.plotly_chart(chart_layout(fig), use_container_width=True)
    for column, (_, row) in zip(st.columns(2), metrics.iterrows()):
        with column:
            fig = go.Figure(go.Heatmap(z=[[int(row.tn), int(row.fp)], [int(row.fn), int(row.tp)]],
                                       x=["Prédit normal", "Prédit suspect"], y=["Réel normal", "Réel suspect"],
                                       texttemplate="%{z}", colorscale="Teal", showscale=False))
            fig.update_layout(title=row.method, height=280)
            st.plotly_chart(chart_layout(fig), use_container_width=True)
    st.markdown("#### Délais des scénarios")
    st.caption("Délai = fin de la première fenêtre signalée − début du scénario. Estimation hors ligne ; livraison des logs et temps de calcul exclus. Les scénarios manqués restent sans délai.")
    st.dataframe(evaluation.delays, hide_index=True, use_container_width=True)
    st.markdown("#### Faux positifs et anomalies manquées")
    if evaluation.errors.empty:
        st.info("Aucune erreur sur ce jeu de test.")
    else:
        st.dataframe(evaluation.errors, hide_index=True, use_container_width=True)
    st.write("Un changement autorisé peut ressembler à une anomalie ; une séquence discrète peut ressembler à une activité normale. Les labels décrivent l'intention simulée, que les sept compteurs ne révèlent pas toujours.")
    st.info("Ces résultats mesurent un laboratoire synthétique. Ils ne démontrent pas une performance sur une infrastructure AWS réelle.")
    st.download_button("↓ Exporter les métriques", csv_bytes(metrics), "metriques.csv", "text/csv")
    st.download_button("↓ Exporter les délais", csv_bytes(evaluation.delays), "delais.csv", "text/csv")


def render_demos(rules, stamp):
    st.subheader("Scénarios de démonstration")
    st.write("Chaque bouton charge de vrais événements synthétiques et exécute les deux moteurs. Le verdict affiché est celui du calcul.")
    scenarios = [
        ("Activité normale", "normal", "Consultations IAM variées pendant les horaires ouvrés."),
        ("Scénario A · Privilèges", "a", "Séquence de modifications de permissions inhabituelles pour l'identité."),
        ("Scénario B · Clé d'accès", "b", "Création de clé puis nombreux appels IAM rapprochés."),
        ("Scénario C · Multiplication IAM", "c", "Pic d'activité, diversité d'actions et refus d'accès hors horaires."),
    ]
    for column, (title, key, description) in zip(st.columns(4), scenarios):
        with column:
            st.markdown(f"#### {title}")
            st.write(description)
            if st.button("Charger et détecter", key=f"demo_{key}", use_container_width=True, type="primary" if key != "normal" else "secondary"):
                run_source((DATA_DIR / f"demo_{key}.json").read_bytes(), f"demo_{key}.json", rules, stamp)
    result = st.session_state["analysis"]
    st.caption(f"Source active : {st.session_state['source_name']}")
    st.dataframe(result_table(result), hide_index=True, use_container_width=True)
    st.write("Choisissez « Investigation des alertes » pour examiner les événements, les IP et les caractéristiques de cette analyse.")
    download_results(result)


def main():
    settings = get_settings()
    with st.sidebar:
        st.markdown("### 🛡️ CloudTrail Sentinel")
        st.caption("LABORATOIRE IAM · LOCAL")
        page = st.radio("Navigation", PAGES, label_visibility="collapsed")
        st.divider()
        st.caption(f"Fenêtres : {settings.window_minutes} min · UTC\n\nHoraires : {settings.business_start_hour} h–{settings.business_end_hour} h")
        with st.expander("Seuils des règles"):
            defaults = settings.rules.model_dump()
            rules = {key: st.number_input(label, min_value=minimum, value=defaults[key], step=1, key=key)
                     for key, label, minimum in [
                         ("privilege_changes", "R01 · modifications", 1),
                         ("access_key_followup_events", "R02 · appels après clé", 1),
                         ("access_denied", "R03 · refus d'accès", 1),
                         ("sensitive_ip_count", "R04 · IP distinctes", 2)]}
            st.caption("Changements appliqués à la source active et à l'évaluation. Les paramètres ML restent figés.")
        with st.expander("Préparer le laboratoire"):
            st.write("Recrée les jeux avec la graine 42, entraîne le modèle et recalcule les rapports locaux.")
            if st.button("Générer, entraîner et évaluer", use_container_width=True):
                try:
                    from scripts.bootstrap import bootstrap
                    with st.spinner("Préparation du laboratoire…"):
                        bootstrap()
                    st.cache_resource.clear()
                    st.cache_data.clear()
                    for key in ("analysis", "source_bytes", "source_name", "analysis_rules", "analysis_model_stamp"):
                        st.session_state.pop(key, None)
                    st.success("Données, modèle et rapports prêts.")
                except (ValueError, OSError) as exc:
                    st.error(str(exc))
        st.caption("Isolation Forest + quatre règles\n\nAucun compte AWS requis")
    st.markdown("""<div class="sentinel-hero"><div class="sentinel-eyebrow">CLOUD SECURITY / BEHAVIORAL ANALYTICS</div>
    <h1>CloudTrail Sentinel</h1><p>Détecter, comparer et comprendre les anomalies IAM.<br>Un laboratoire reproductible fondé sur des événements CloudTrail synthétiques.</p></div>""", unsafe_allow_html=True)
    st.caption("Une anomalie statistique est un signal d'investigation, pas une attaque confirmée.")
    if not MODEL_PATH.exists() or not (DATA_DIR / "demo_normal.json").exists():
        st.info("Préparez les données et le modèle avec le bouton « Générer, entraîner et évaluer » dans la barre latérale.")
        return
    stamp = MODEL_PATH.stat().st_mtime_ns
    try:
        detector = load_detector(stamp)
        detector.assert_compatible(settings)
        if "analysis" not in st.session_state:
            apply_source((DATA_DIR / "demo_normal.json").read_bytes(), "demo_normal.json", rules, stamp)
        elif st.session_state.get("analysis_rules") != rules or st.session_state.get("analysis_model_stamp") != stamp:
            apply_source(st.session_state["source_bytes"], st.session_state["source_name"], rules, stamp)
    except (ValueError, OSError) as exc:
        st.error(str(exc))
        st.info("Utilisez « Générer, entraîner et évaluer » pour reconstruire les artefacts avec la configuration actuelle.")
        return
    st.caption(f"SOURCE ACTIVE · {st.session_state['source_name']} · {len(st.session_state['analysis'].windows)} fenêtres")
    if "analysis_notice" in st.session_state:
        st.success(st.session_state.pop("analysis_notice"))
    result = st.session_state["analysis"]
    if page == PAGES[0]:
        render_dashboard(result)
    elif page == PAGES[1]:
        render_analysis(result, rules, stamp)
    elif page == PAGES[2]:
        render_investigation(result, detector)
    elif page == PAGES[3]:
        try:
            render_evaluation(rules, stamp)
        except (ValueError, OSError) as exc:
            st.error(str(exc))
    else:
        render_demos(rules, stamp)
    with st.expander("Méthode et paramètres"):
        st.write("Modèle entraîné sur les fenêtres normales ; seuil calibré séparément sur une validation normale. Contamination='auto' n'est pas notre seuil de décision final.")
        st.json({"model": detector.metadata["parameters"], "threshold": detector.threshold,
                 "training_windows": detector.metadata["training_windows"], "validation_windows": detector.metadata["validation_windows"],
                 "observed_validation_fpr": detector.metadata["observed_validation_fpr"]})
        st.write("R04 décrit une diversité d'IP dans la fenêtre. R02 ne relie pas les événements entre fenêtres.")
        st.caption("Guide pédagogique : docs/guide_pedagogique.md · Soutenance : docs/soutenance.md")


if __name__ == "__main__":
    main()
