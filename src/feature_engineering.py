"""Agrégation comportementale : identité x fenêtre temporelle fixe UTC."""
from __future__ import annotations

import pandas as pd

from src.config import FEATURE_COLUMNS, Settings, get_settings

WINDOW_COLUMNS = ["window_id", "identity", "window_start", "window_end", "event_ids", *FEATURE_COLUMNS]


def build_windows(events_df: pd.DataFrame, settings: Settings | None = None) -> pd.DataFrame:
    """Produit des fenêtres [début, fin[ avec des caractéristiques numériques.

    Seules les sept caractéristiques de FEATURE_COLUMNS sont admises par le
    modèle. event_ids reste un lien d'investigation, jamais une caractéristique.
    ``floor`` est ancré à l'époque Unix UTC pour des fenêtres reproductibles,
    même si la durée choisie ne divise pas exactement une journée.
    """
    settings = settings or get_settings()
    duration = pd.Timedelta(minutes=settings.window_minutes)
    if events_df.empty:
        return _window_frame([])

    frame = events_df.sort_values(["timestamp", "event_id"], kind="stable").copy()
    frame["_window_start"] = frame["timestamp"].dt.floor(f"{settings.window_minutes}min")
    rows = []
    for (identity, start), group in frame.groupby(["identity", "_window_start"], sort=True):
        rows.append({
            "window_id": f"{identity}|{start.isoformat()}",
            "identity": identity,
            "window_start": start,
            "window_end": start + duration,
            "event_ids": group["event_id"].tolist(),
            "event_count": len(group),
            "unique_actions": group["event_name"].nunique(),
            "failed_requests": group["error_code"].ne("").sum(),
            "sensitive_actions": group["is_sensitive"].sum(),
            "unique_source_ips": group["source_ip"].nunique(),
            "off_hours_events": group["is_off_hours"].sum(),
            "privilege_changes": group["is_privilege"].sum(),
        })
    result = _window_frame(rows)
    return result.sort_values(["window_start", "identity"], kind="stable").reset_index(drop=True)


def _window_frame(rows: list[dict]) -> pd.DataFrame:
    """Construit le tableau de sortie et fixe les types de ses colonnes."""
    result = pd.DataFrame(rows, columns=WINDOW_COLUMNS)
    # Même schéma pour zéro, une ou plusieurs fenêtres.
    for column in ("window_start", "window_end"):
        result[column] = pd.to_datetime(result[column], utc=True)
    for feature in FEATURE_COLUMNS:
        result[feature] = result[feature].astype("int64")
    return result
