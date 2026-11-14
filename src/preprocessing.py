"""Normalisation des événements IAM, chronologie UTC et contexte analyste."""
from __future__ import annotations

import pandas as pd

from src.config import PRIVILEGE_ACTIONS, SENSITIVE_ACTIONS, Settings, get_settings

EVENT_COLUMNS = [
    "event_id", "timestamp", "identity", "event_name", "source_ip", "error_code",
    "is_sensitive", "is_privilege", "is_off_hours", "event_source", "aws_region",
    "user_agent", "request_parameters", "response_elements", "user_identity",
]


def prepare_events(events: list[dict], settings: Settings | None = None) -> pd.DataFrame:
    """Extrait uniquement les événements IAM préalablement validés.

    L'identité est l'ARN exact (y compris une session assumed-role), ou
    ``accountId:principalId``. Aucune consolidation de sessions de rôle n'est
    inférée ; cette limite doit être prise en compte avec des traces réelles.
    La plage ouvrée est [business_start_hour, business_end_hour[, en UTC.
    """
    settings = settings or get_settings()
    rows = []
    for event in events:
        if event["eventSource"] != "iam.amazonaws.com":
            continue
        user = event["userIdentity"]
        identity = user.get("arn") or f"{user['accountId']}:{user['principalId']}"
        timestamp = pd.Timestamp(event["eventTime"])
        if timestamp.tzinfo is None:
            raise ValueError("Un événement normalisé doit avoir un fuseau horaire.")
        timestamp = timestamp.tz_convert("UTC")
        name = event["eventName"]
        rows.append({
            "event_id": event["eventID"],
            "timestamp": timestamp,
            "identity": identity,
            "event_name": name,
            "source_ip": event["sourceIPAddress"],
            "error_code": event.get("errorCode") or "",
            "is_sensitive": name in SENSITIVE_ACTIONS,
            "is_privilege": name in PRIVILEGE_ACTIONS,
            "is_off_hours": not settings.business_start_hour <= timestamp.hour < settings.business_end_hour,
            "event_source": event["eventSource"],
            "aws_region": event["awsRegion"],
            "user_agent": event.get("userAgent") or "",
            "request_parameters": event.get("requestParameters"),
            "response_elements": event.get("responseElements"),
            "user_identity": user,
        })
    frame = pd.DataFrame(rows, columns=EVENT_COLUMNS)
    frame["timestamp"] = pd.to_datetime(frame["timestamp"], utc=True)
    for column in ("is_sensitive", "is_privilege", "is_off_hours"):
        frame[column] = frame[column].astype(bool)
    return frame.sort_values(["timestamp", "event_id"], kind="stable").reset_index(drop=True)
