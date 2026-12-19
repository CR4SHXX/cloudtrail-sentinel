"""Conditions aux bornes et preuves chronologiques du moteur de règles."""
import pandas as pd
import pytest

from src.config import RuleSettings, Settings
from src.data_loader import load_events
from src.feature_engineering import build_windows
from src.preprocessing import prepare_events
from src.rule_engine import evaluate_rules


def _frames(actions, errors=None, ips=None, timestamps=None, identities=None):
    size = len(actions)
    errors = errors or [None] * size
    ips = ips or ["192.0.2.10"] * size
    timestamps = timestamps or list(range(size))
    identities = identities or ["alice"] * size
    start = pd.Timestamp("2025-01-01T10:00:00Z")
    # Passer par le vrai prétraitement évite de recopier les listes d'actions.
    records = [
        {
            "eventID": f"e{index}",
            "eventTime": (start + pd.Timedelta(seconds=timestamps[index])).isoformat(),
            "eventName": action,
            "errorCode": errors[index],
            "sourceIPAddress": ips[index],
            "eventSource": "iam.amazonaws.com",
            "awsRegion": "us-east-1",
            "userIdentity": {"type": "IAMUser", "arn": f"arn:aws:iam::111122223333:user/{identities[index]}"},
        }
        for index, action in enumerate(actions)
    ]
    events = prepare_events(load_events(records), Settings())
    windows = build_windows(events, Settings())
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


@pytest.mark.parametrize("count,triggered", [(14, False), (15, True), (16, True)])
def test_r02_multiple_successful_keys_use_earliest_proof(count, triggered):
    row = _rules(["CreateAccessKey"] * 2 + ["GetUser"] * (count - 1))
    alerts = [alert for alert in row.rule_alerts if alert["rule_id"] == "R02"]
    assert bool(alerts) is triggered
    if triggered:
        assert len(alerts) == 1
        assert alerts[0]["event_ids"] == [f"e{i}" for i in range(count + 1)]
        assert alerts[0]["observed"] == {"followup_events": count}


def test_r02_equal_time_keys_and_microsecond_followup():
    row = _rules(
        ["CreateAccessKey"] * 2 + ["GetUser"] * 15,
        timestamps=[0, 0] + [0.000001] * 15,
    )
    alert = next(alert for alert in row.rule_alerts if alert["rule_id"] == "R02")
    assert alert["event_ids"][0] == "e0"
    assert "e1" not in alert["event_ids"]
    assert set(alert["event_ids"][1:]) == {f"e{i}" for i in range(2, 17)}
    assert alert["observed"] == {"followup_events": 15}


def test_r02_followup_can_include_failed_calls():
    row = _rules(["CreateAccessKey"] + ["GetUser"] * 15, errors=[None] + ["Throttling"] * 15)
    assert row.rule_ids == ["R02"]
    assert row.rule_alerts[0]["observed"] == {"followup_events": 15}


@pytest.mark.parametrize("separation", ["window", "identity"])
@pytest.mark.parametrize("rule_id,actions,errors,ips", [
    ("R01", ["PutUserPolicy"] * 3, [None] * 3, ["192.0.2.1"] * 3),
    ("R02", ["CreateAccessKey"] + ["GetUser"] * 15, [None] * 16, ["192.0.2.1"] * 16),
    ("R03", ["GetUser"] * 5, ["AccessDenied"] * 5, ["192.0.2.1"] * 5),
    ("R04", ["CreateUser", "GetUser"], [None] * 2, ["192.0.2.1", "192.0.2.2"]),
])
def test_rules_do_not_combine_windows_or_identities(separation, rule_id, actions, errors, ips):
    assert rule_id in _rules(actions, errors=errors, ips=ips).rule_ids
    size = len(actions)
    kwargs = {"timestamps": [899.999999] + [900] * (size - 1)} if separation == "window" else {
        "identities": ["alice"] + ["bob"] * (size - 1)
    }
    windows, events = _frames(actions, errors=errors, ips=ips, **kwargs)
    result = evaluate_rules(windows, events, Settings())
    assert len(result) == 2
    assert all(rule_id not in ids for ids in result.rule_ids)


@pytest.mark.parametrize("rule_id,field,threshold,actions,kwargs", [
    ("R01", "privilege_changes", 2, ["PutUserPolicy"] * 2, {}),
    ("R02", "access_key_followup_events", 2, ["CreateAccessKey"] + ["GetUser"] * 2, {}),
    ("R03", "access_denied", 2, ["GetUser"] * 2, {"errors": ["AccessDenied"] * 2}),
    ("R04", "sensitive_ip_count", 3, ["CreateUser"] + ["GetUser"] * 2,
     {"ips": ["192.0.2.1", "192.0.2.2", "192.0.2.3"]}),
])
def test_each_configured_threshold_is_inclusive(rule_id, field, threshold, actions, kwargs):
    windows, events = _frames(actions, **kwargs)
    at_threshold = Settings(rules=RuleSettings(**{field: threshold}))
    below_threshold = Settings(rules=RuleSettings(**{field: threshold + 1}))
    assert rule_id in evaluate_rules(windows, events, at_threshold).iloc[0].rule_ids
    assert rule_id not in evaluate_rules(windows, events, below_threshold).iloc[0].rule_ids


def test_r03_ignores_other_errors_and_preserves_exact_proofs():
    errors = ["AccessDenied", "Throttling", "AccessDeniedException", "accessdenied", "AccessDenied", "AccessDenied", "AccessDeniedException"]
    row = _rules(["GetUser"] * len(errors), errors=errors)
    assert row.rule_ids == ["R03"]
    assert row.rule_alerts[0]["event_ids"] == ["e0", "e2", "e4", "e5", "e6"]
    assert row.rule_alerts[0]["observed"] == {"access_denied": 5}


def test_r04_counts_failed_sensitive_attempt_and_keeps_ip_evidence():
    row = _rules(["CreateUser", "GetUser"], errors=["AccessDenied", None], ips=["192.0.2.1", "192.0.2.2"])
    assert row.rule_ids == ["R04"]
    assert row.rule_alerts[0]["event_ids"] == ["e0", "e1"]
    assert row.rule_alerts[0]["observed"] == {"unique_source_ips": 2, "sensitive_actions": 1}


def test_all_rules_keep_separate_proofs_without_mutating_inputs():
    windows, events = _frames(
        ["CreateAccessKey"] + ["PutUserPolicy"] * 3 + ["GetUser"] * 12,
        errors=[None] + ["AccessDenied"] * 5 + [None] * 10,
        ips=["192.0.2.1"] * 8 + ["192.0.2.2"] * 8,
    )
    original_windows, original_events = windows.copy(deep=True), events.copy(deep=True)
    expected = evaluate_rules(windows, events, Settings())
    # L'ordre d'import et celui des références ne doivent pas dicter la chronologie.
    shuffled_windows = windows.copy(deep=True)
    shuffled_windows.at[0, "event_ids"] = list(reversed(windows.iloc[0].event_ids))
    actual = evaluate_rules(shuffled_windows, events.iloc[::-1], Settings())
    pd.testing.assert_frame_equal(actual, expected)
    pd.testing.assert_frame_equal(windows, original_windows)
    pd.testing.assert_frame_equal(events, original_events)
    row = actual.iloc[0]
    assert row.rule_anomaly
    assert row.rule_ids == ["R01", "R02", "R03", "R04"]
    proofs = {alert["rule_id"]: alert["event_ids"] for alert in row.rule_alerts}
    assert proofs == {
        "R01": ["e1", "e2", "e3"],
        "R02": [f"e{i}" for i in range(16)],
        "R03": [f"e{i}" for i in range(1, 6)],
        "R04": [f"e{i}" for i in range(16)],
    }
