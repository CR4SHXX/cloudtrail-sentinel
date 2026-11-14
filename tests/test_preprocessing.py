"""Validation du contrat JSON et des comptes utilisés par les deux moteurs."""
from copy import deepcopy
from datetime import datetime, timezone
import json

import pandas as pd
import pytest

from src.config import FEATURE_COLUMNS, Settings
from src.data_loader import DataValidationError, load_events
from src.feature_engineering import WINDOW_COLUMNS, build_windows
from src.preprocessing import EVENT_COLUMNS, prepare_events


def make_event(event_id="event-1", time="2026-01-01T09:01:00Z", action="GetUser", **kwargs):
    event = {
        "eventTime": time, "eventSource": "iam.amazonaws.com", "eventName": action,
        "awsRegion": "us-east-1", "sourceIPAddress": "192.0.2.1",
        "userAgent": "aws-cli/2.test", "eventID": event_id,
        "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/alice"},
        "requestParameters": {"userName": "alice"}, "responseElements": None,
    }
    event.update(kwargs)
    return event


def test_valid_formats_and_utc(tmp_path):
    event = make_event(time="2026-01-01T10:01:00+01:00")
    path = tmp_path / "events.json"
    path.write_text(json.dumps({"Records": [event]}), encoding="utf-8")
    expected = datetime(2026, 1, 1, 9, 1, tzinfo=timezone.utc)
    for source in (path, str(path), path.read_bytes(), path.read_text(), {"Records": [event]}, [event]):
        assert load_events(source)[0]["eventTime"] == expected


@pytest.mark.parametrize("source", [b"", "  ", b"not-json", b"\xff", {}, None, {"Records": {}}, "null", '"hello"'])
def test_invalid_documents(source):
    with pytest.raises(DataValidationError):
        load_events(source)


def test_empty_arrays_have_stable_schema():
    assert load_events({"Records": []}) == []
    assert load_events([]) == []
    events = prepare_events([])
    windows = build_windows(events)
    assert events.empty and list(events.columns) == EVENT_COLUMNS
    assert windows.empty and list(windows.columns) == WINDOW_COLUMNS


@pytest.mark.parametrize("field,value", [
    ("eventTime", "2026-01-01T09:00:00"), ("eventTime", 1700000000),
    ("eventName", 7), ("eventID", " "), ("sourceIPAddress", None),
    ("userIdentity", {"type": "IAMUser", "userName": "alice"}),
    ("requestParameters", []),
])
def test_malformed_record_rejects_entire_document(field, value):
    bad = make_event("bad", **{field: value})
    with pytest.raises(DataValidationError, match="Événement 2"):
        load_events([make_event(), bad])


def test_duplicate_event_ids_rejected():
    with pytest.raises(DataValidationError, match="dupliqué"):
        load_events([make_event(), make_event()])


def test_identity_fallback_and_non_iam_filter():
    identity = {"type": "AssumedRole", "accountId": "111122223333", "principalId": "role:session"}
    events = load_events([make_event(userIdentity=identity), make_event("other", eventSource="s3.amazonaws.com")])
    result = prepare_events(events)
    assert len(result) == 1
    assert result.iloc[0].identity == "111122223333:role:session"


def test_feature_counts_boundaries_and_identity():
    events = [
        make_event("1", "2026-01-01T07:59:00Z", "AttachUserPolicy"),
        make_event("2", "2026-01-01T08:00:00Z", "GetUser", errorCode="AccessDenied"),
        make_event("3", "2026-01-01T08:14:59Z", "PutUserPolicy", sourceIPAddress="192.0.2.2"),
        make_event("4", "2026-01-01T08:15:00Z", "ListRoles"),
        make_event("5", "2026-01-01T08:10:00Z", "GetRole", userIdentity={"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/bob"}),
    ]
    normalized = prepare_events(load_events(list(reversed(events))))
    assert normalized.event_id.tolist() == ["1", "2", "5", "3", "4"]
    result = build_windows(normalized)
    assert len(result) == 4
    row = result[result.event_count == 2].iloc[0]
    assert row.event_ids == ["2", "3"]
    assert row[FEATURE_COLUMNS].tolist() == [2, 2, 1, 1, 2, 0, 1]
    assert result.iloc[0].off_hours_events == 1
    assert row.window_end == pd.Timestamp("2026-01-01T08:15:00Z")


def test_labels_and_arbitrary_ids_do_not_change_features():
    original = [make_event(), make_event("2", action="CreateAccessKey")]
    altered = deepcopy(original)
    for i, event in enumerate(altered):
        event.update({"is_anomaly": True, "scenario_id": "secret", "label": 1, "eventID": f"new-{i}"})
    first = build_windows(prepare_events(load_events(original)))
    second = build_windows(prepare_events(load_events(altered)))
    pd.testing.assert_frame_equal(first[FEATURE_COLUMNS], second[FEATURE_COLUMNS])
    assert not any(column in second for column in ("label", "scenario_id", "is_anomaly"))


def test_configurable_windows_and_off_hours():
    settings = Settings(window_minutes=30, business_start_hour=10, business_end_hour=18)
    normalized = prepare_events(load_events([make_event(), make_event("2", "2026-01-01T09:29:59Z")]), settings)
    result = build_windows(normalized, settings)
    assert len(result) == 1
    assert result.iloc[0].event_count == 2
    assert result.iloc[0].off_hours_events == 2
    assert result.iloc[0].window_end == pd.Timestamp("2026-01-01T09:30:00Z")
