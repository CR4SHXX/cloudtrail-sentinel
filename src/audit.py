"""Journal local des décisions, un fichier atomique par calcul terminé."""
from datetime import datetime, timezone
from hashlib import sha256
import json
from uuid import uuid4

from src.config import ROOT

AUDIT_DIR = ROOT / "audit"


def log_analysis(result, source, rules, *, metrics=None):
    analysis_id = uuid4().hex
    now = datetime.now(timezone.utc)
    decisions = [
        {
            "window_sha256": sha256(row.window_id.encode("utf-8")).hexdigest(),
            "start": row.window_start.isoformat(),
            "end": row.window_end.isoformat(),
            "rule_ids": row.rule_ids,
            "rule_anomaly": bool(row.rule_anomaly),
            "ml_anomaly": bool(row.ml_anomaly),
            "anomaly_score": float(row.anomaly_score),
            "threshold": float(row.threshold),
        }
        for row in result.results.itertuples(index=False)
    ]
    entry = {
        "analysis_id": analysis_id,
        "timestamp_utc": now.isoformat(),
        "source": source,
        "events": len(result.events),
        "alerts": len(result.alerts),
        "rules": rules,
        "decisions": decisions,
    }
    if metrics is not None:
        entry["metrics"] = json.loads(metrics.to_json(orient="records"))
    payload = json.dumps(entry, ensure_ascii=False, allow_nan=False, indent=2)
    AUDIT_DIR.mkdir(parents=True, exist_ok=True)
    target = AUDIT_DIR / f"{now:%Y%m%dT%H%M%S%fZ}_{analysis_id}.json"
    temporary = target.with_suffix(".tmp")
    try:
        temporary.write_text(payload, encoding="utf-8")
        temporary.replace(target)
    finally:
        temporary.unlink(missing_ok=True)
    return analysis_id
