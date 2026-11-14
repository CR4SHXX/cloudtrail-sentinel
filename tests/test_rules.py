"""Conditions aux bornes et preuves chronologiques du moteur de règles."""
import pandas as pd
import pytest

from src.config import RuleSettings, Settings
from src.rule_engine import evaluate_rules


def _frames(actions, errors=None, ips=None, timestamps=None):
    size = len(actions)
    errors = errors or [None] * size
    ips = ips or ["192.0.2.10"] * size
    timestamps = timestamps or list(range(size))
    start = pd.Timestamp("2025-01-01T10:00:00Z")
    events = pd.DataFrame([
        {
            "event_id": f"e{index}",
            "timestamp": start + pd.Timedelta(seconds=timestamps[index]),
            "event_name": action,
            "error_code": errors[index],
            "source_ip": ips[index],
            "is_privilege": action in {"AttachUserPolicy", "PutUserPolicy"},
            "is_sensitive": action in {"AttachUserPolicy", "PutUserPolicy", "CreateAccessKey"},
        }
        for index, action in enumerate(actions)
    ])
    windows = pd.DataFrame([{"window_id": "window", "event_ids": events.event_id.tolist()}])
    return windows, events


def _rules(actions, **kwargs):
    windows, events = _frames(actions, **kwargs)
    return evaluate_rules(windows, events).iloc[0]


def test_r01_threshold_includes_denied_attempts():
    assert "R01" not in _rules(["PutUserPolicy"] * 2).rule_ids
    row = _rules(["PutUserPolicy"] * 3, errors=["AccessDenied"] * 3)
    assert row.rule_ids == ["R01"]
    assert row.rule_alerts[0]["event_ids"] == ["e0", "e1", "e2"]
    assert row.rule_alerts[0]["severity"]
    assert row.rule_alerts[0]["condition"] == "privilege_changes >= 3"


def test_r02_requires_success_and_followup_in_order():
    assert "R02" in _rules(["CreateAccessKey"] + ["ListUsers"] * 15).rule_ids
    assert "R02" not in _rules(["CreateAccessKey"] + ["ListUsers"] * 14).rule_ids
    assert "R02" not in _rules(["ListUsers"] * 15 + ["CreateAccessKey"]).rule_ids
    assert "R02" not in _rules(
        ["CreateAccessKey"] + ["ListUsers"] * 15,
        errors=["AccessDenied"] + [None] * 15,
    ).rule_ids


def test_r02_same_timestamp_is_not_followup():
    row = _rules(["CreateAccessKey"] + ["ListUsers"] * 15, timestamps=[0] * 16)
    assert "R02" not in row.rule_ids


def test_r02_later_successful_key_can_trigger():
    actions = ["CreateAccessKey", "CreateAccessKey"] + ["ListUsers"] * 15
    row = _rules(actions, errors=["AccessDenied", None] + [None] * 15)
    proof = next(alert for alert in row.rule_alerts if alert["rule_id"] == "R02")
    assert proof["event_ids"][0] == "e1"
    assert "e0" not in proof["event_ids"]


def test_r03_mixed_denial_codes_threshold():
    row = _rules(["ListUsers"] * 5, errors=["AccessDenied"] * 3 + ["AccessDeniedException"] * 2)
    assert row.rule_ids == ["R03"]
    assert "R03" not in _rules(["ListUsers"] * 5, errors=["AccessDenied"] * 4 + ["Throttling"]).rule_ids


def test_r04_requires_diverse_ips_and_sensitive_action():
    assert "R04" not in _rules(["CreateAccessKey"], ips=["203.0.113.99"]).rule_ids
    assert "R04" not in _rules(["ListUsers"] * 2, ips=["192.0.2.10", "203.0.113.99"]).rule_ids
    row = _rules(["CreateAccessKey", "ListUsers"], ips=["192.0.2.10", "203.0.113.99"])
    assert row.rule_ids == ["R04"]
    assert row.rule_alerts[0]["event_ids"] == ["e0", "e1"]


def test_thresholds_are_configurable():
    windows, events = _frames(["PutUserPolicy"] * 2)
    settings = Settings(rules=RuleSettings(privilege_changes=2))
    assert evaluate_rules(windows, events, settings).iloc[0].rule_ids == ["R01"]


def test_no_rules_on_readonly_activity():
    row = _rules(["GetUser", "ListUsers", "ListRoles"])
    assert not row.rule_anomaly
    assert row.rule_alerts == []


def test_empty_windows_have_stable_schema():
    result = evaluate_rules(pd.DataFrame(), pd.DataFrame())
    assert result.empty
    assert result.columns.tolist() == ["window_id", "rule_anomaly", "rule_ids", "rule_alerts"]


def test_missing_evidence_raises_clear_error():
    windows, events = _frames(["ListUsers"])
    windows.at[0, "event_ids"] = ["missing"]
    with pytest.raises(ValueError, match="eventID absent"):
        evaluate_rules(windows, events)


def test_labels_do_not_change_rules():
    windows, events = _frames(["PutUserPolicy"] * 3)
    expected = evaluate_rules(windows, events)
    events["is_anomaly"] = False
    events["scenario_type"] = "normal"
    windows["is_anomaly"] = False
    actual = evaluate_rules(windows, events)
    assert actual.to_dict("records") == expected.to_dict("records")
