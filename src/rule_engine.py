"""Baseline déterministe : quatre règles, mêmes fenêtres que le modèle ML.

Les modifications de permissions comptent les tentatives, même échouées. R02
exige en revanche une création de clé réussie avant les appels suivants. R04
décrit une diversité d'IP dans la fenêtre ; aucune réputation ou notion d'IP
historiquement nouvelle n'est déduite. Les preuves sont de vrais eventID.
"""
from __future__ import annotations

from typing import Any

import pandas as pd

from src.config import Settings, get_settings


RULE_DEFINITIONS = {
    "R01": {
        "name": "Modifications répétées des privilèges",
        "description": "Plusieurs tentatives de modification des permissions dans la même fenêtre.",
        "severity": "Élevée",
    },
    "R02": {
        "name": "Création de clé puis activité élevée",
        "description": "Une création de clé réussie précède de nombreux appels IAM dans la fenêtre.",
        "severity": "Élevée",
    },
    "R03": {
        "name": "Refus d'accès répétés",
        "description": "De nombreuses réponses AccessDenied sont observées pour la même identité.",
        "severity": "Moyenne",
    },
    "R04": {
        "name": "Action sensible et plusieurs adresses IP",
        "description": "Une action sensible et plusieurs IP source coexistent dans la même fenêtre.",
        "severity": "Moyenne",
    },
}
RESULT_COLUMNS = ["window_id", "rule_anomaly", "rule_ids", "rule_alerts"]


def _alert(rule_id: str, condition: str, proofs: pd.DataFrame, **observed: Any) -> dict:
    return {
        "rule_id": rule_id,
        **RULE_DEFINITIONS[rule_id],
        "condition": condition,
        "event_ids": proofs["event_id"].astype(str).tolist(),
        "observed": observed,
    }


def evaluate_rules(
    windows: pd.DataFrame,
    events_df: pd.DataFrame,
    settings: Settings | None = None,
) -> pd.DataFrame:
    """Retourne une ligne par fenêtre, sans consulter de vérité terrain.

    Une règle détectée reste une hypothèse à investiguer. Les seuils ne sont
    jamais ajustés en fonction du label réel. R02 ne franchit pas la frontière
    d'une fenêtre, limite volontaire de cette baseline simple.
    Les entrées viennent de prepare_events/build_windows : chaque eventID est
    unique et chaque fenêtre ne contient qu'une identité. Les preuves détaillées
    sont dans rule_alerts ; une même fenêtre peut déclencher plusieurs règles.
    """
    settings = settings or get_settings()
    thresholds = settings.rules
    if windows.empty:
        return pd.DataFrame({
            "window_id": pd.Series(dtype="str"),
            "rule_anomaly": pd.Series(dtype="bool"),
            "rule_ids": pd.Series(dtype="object"),
            "rule_alerts": pd.Series(dtype="object"),
        })
    indexed = events_df.set_index("event_id", drop=False)
    rows = []
    for window in windows.itertuples(index=False):
        try:
            group = indexed.loc[list(window.event_ids)].reset_index(drop=True).sort_values(
                ["timestamp", "event_id"], kind="stable"
            )
        except KeyError as exc:
            raise ValueError("Une fenêtre référence un eventID absent des événements.") from exc
        alerts: list[dict] = []

        privilege = group[group["is_privilege"].astype(bool)]
        if len(privilege) >= thresholds.privilege_changes:
            alerts.append(_alert(
                "R01", f"privilege_changes >= {thresholds.privilege_changes}",
                privilege, privilege_changes=len(privilege),
            ))

        successful = group["error_code"].fillna("").astype(str).eq("")
        successful_keys = group[group["event_name"].eq("CreateAccessKey") & successful]
        if not successful_keys.empty:
            # La première création réussie maximise le nombre d'appels suivants.
            # Si elle ne suffit pas, aucune création plus tardive ne peut suffire.
            first_key = successful_keys.iloc[:1]
            following = group[group["timestamp"] > first_key.iloc[0]["timestamp"]]
            if len(following) >= thresholds.access_key_followup_events:
                proofs = pd.concat([first_key, following], ignore_index=True)
                alerts.append(_alert(
                    "R02", (
                        "CreateAccessKey réussi puis "
                        f">= {thresholds.access_key_followup_events} événements IAM "
                        "strictement postérieurs dans la fenêtre"
                    ), proofs, followup_events=len(following),
                ))

        denied = group[group["error_code"].isin(["AccessDenied", "AccessDeniedException"])]
        if len(denied) >= thresholds.access_denied:
            alerts.append(_alert(
                "R03", f"AccessDenied ou AccessDeniedException >= {thresholds.access_denied}",
                denied, access_denied=len(denied),
            ))

        ips = int(group["source_ip"].nunique())
        sensitive = int(group["is_sensitive"].astype(bool).sum())
        if ips >= thresholds.sensitive_ip_count and sensitive > 0:
            # Toutes les lignes sont conservées afin de prouver à la fois la
            # diversité d'IP et la présence de l'action sensible.
            alerts.append(_alert(
                "R04", (
                    f"unique_source_ips >= {thresholds.sensitive_ip_count} "
                    "et sensitive_actions >= 1 (même fenêtre)"
                ), group, unique_source_ips=ips, sensitive_actions=sensitive,
            ))
        rows.append({
            "window_id": window.window_id,
            "rule_anomaly": bool(alerts),
            "rule_ids": [alert["rule_id"] for alert in alerts],
            "rule_alerts": alerts,
        })
    return pd.DataFrame(rows, columns=RESULT_COLUMNS)
