from datetime import UTC

import pytest

from src.ml_engine.anomaly_detector import (
    calculate_historical_features,
    detect_anomalies,
)


def create_test_events():
    events = []
    from datetime import datetime, timedelta

    base_time = datetime(2026, 11, 27, 10, 0, tzinfo=UTC)

    for index in range(10):
        events.append({
          "timestamp": (base_time + timedelta(minutes=index)).isoformat(),  
            "event_id": f"EVENT-{index}",
            "event_type": "successful_login",
            "username": "user@example.com",
            "source_ip": "192.0.2.10",
            "hostname": "SERVER-01",
        })

    events.extend([
        {
            "event_id": "EVENT-11",
            "timestamp": (base_time + timedelta(minutes=10)).isoformat(),
            "event_type": "failed_login",
            "username": "admin@example.com",
            "source_ip": "203.0.113.50",
            "hostname": "SERVER-02",
        },
        {
            "event_id": "EVENT-12",
            "timestamp": (base_time + timedelta(minutes=11)).isoformat(),
            "event_type": "malware_detected",
            "username": "admin@example.com",
            "source_ip": "203.0.113.50",
            "hostname": "SERVER-02",
        },
    ])

    return events


def test_detect_anomalies_returns_list():
    events = create_test_events()

    result = detect_anomalies(events)

    assert isinstance(result, list)


def test_anomaly_results_contain_required_fields():
    events = create_test_events()

    result = detect_anomalies(events)

    if result:
        anomaly = result[0]

        assert "event_id" in anomaly
        assert "anomaly_score" in anomaly
        assert anomaly["detection_method"] == "isolation_forest"


def test_insufficient_events_return_empty_list():
    events = create_test_events()[:4]

    result = detect_anomalies(events)

    assert result == []


def test_invalid_contamination_raises_error():
    events = create_test_events()

    with pytest.raises(ValueError):
        detect_anomalies(events, contamination=0)

def test_maximum_valid_contamination():
    result = detect_anomalies(
        create_test_events(),
        contamination=0.5,
    )

    assert isinstance(result, list)


def test_contamination_above_maximum_raises_error():
    with pytest.raises(ValueError):
        detect_anomalies(
            create_test_events(),
            contamination=0.6,
        )

def test_anomaly_scores_are_finite():
    import math

    result = detect_anomalies(create_test_events())

    for anomaly in result:
        assert math.isfinite(anomaly["anomaly_score"])
        assert anomaly["anomaly_score"] < 0

def test_historical_features_count_failed_logins_from_same_ip():
    events = [
        {
            "event_id": "EVENT-1",
            "timestamp": "2026-11-27T10:00:00Z",
            "event_type": "failed_login",
            "username": "admin@example.com",
            "source_ip": "192.0.2.10",
        },
        {
            "event_id": "EVENT-2",
            "timestamp": "2026-11-27T10:02:00Z",
            "event_type": "failed_login",
            "username": "admin@example.com",
            "source_ip": "192.0.2.10",
        },
        {
            "event_id": "EVENT-3",
            "timestamp": "2026-11-27T10:03:00Z",
            "event_type": "successful_login",
            "username": "admin@example.com",
            "source_ip": "192.0.2.10",
        },
    ]

    result = calculate_historical_features(events, 2)

    assert result["failed_logins_from_ip"] == 2


def test_historical_features_count_distinct_usernames_per_ip():
    events = [
        {
            "event_id": "EVENT-1",
            "timestamp": "2026-11-27T10:00:00Z",
            "event_type": "failed_login",
            "username": "user1@example.com",
            "source_ip": "192.0.2.10",
        },
        {
            "event_id": "EVENT-2",
            "timestamp": "2026-11-27T10:02:00Z",
            "event_type": "failed_login",
            "username": "user2@example.com",
            "source_ip": "192.0.2.10",
        },
        {
            "event_id": "EVENT-3",
            "timestamp": "2026-11-27T10:03:00Z",
            "event_type": "failed_login",
            "username": "user1@example.com",
            "source_ip": "192.0.2.10",
        },
    ]

    result = calculate_historical_features(events, 2)

    assert result["usernames_targeted_by_ip"] == 2





def test_historical_features_exclude_future_events():
    events = [
        {
            "event_id": "EVENT-1",
            "timestamp": "2026-11-27T10:00:00Z",
            "event_type": "successful_login",
            "username": "admin@example.com",
            "source_ip": "192.0.2.10",
        },
        {
            "event_id": "EVENT-2",
            "timestamp": "2026-11-27T10:02:00Z",
            "event_type": "failed_login",
            "username": "admin@example.com",
            "source_ip": "192.0.2.10",
        },
    ]

    result = calculate_historical_features(events, 0)

    assert result["failed_logins_from_ip"] == 0
    assert result["usernames_targeted_by_ip"] == 0   


def test_historical_features_reject_zero_window():
    events = [
        {
            "event_id": "EVENT-1",
            "timestamp": "2026-11-27T10:00:00Z",
            "event_type": "failed_login",
            "username": "admin@example.com",
            "source_ip": "192.0.2.10",
        },
    ]

    with pytest.raises(ValueError):
        calculate_historical_features(
            events,
            current_index=0,
            window_minutes=0,
        )


def test_historical_features_reject_invalid_index():
    events = [
        {
            "event_id": "EVENT-1",
            "timestamp": "2026-11-27T10:00:00Z",
            "event_type": "failed_login",
            "username": "admin@example.com",
            "source_ip": "192.0.2.10",
        },
    ]

    with pytest.raises(IndexError):
        calculate_historical_features(events, current_index=5)  


def test_historical_features_handle_out_of_order_events():
    events = [
        {
            "event_id": "EVENT-1",
            "timestamp": "2026-11-27T10:05:00Z",
            "event_type": "successful_login",
            "username": "admin@example.com",
            "source_ip": "192.0.2.10",
        },
        {
            "event_id": "EVENT-2",
            "timestamp": "2026-11-27T10:01:00Z",
            "event_type": "failed_login",
            "username": "admin@example.com",
            "source_ip": "192.0.2.10",
        },
        {
            "event_id": "EVENT-3",
            "timestamp": "2026-11-27T10:06:00Z",
            "event_type": "successful_login",
            "username": "admin@example.com",
            "source_ip": "192.0.2.10",
        },
    ]

    result = calculate_historical_features(events, 0)

    assert result["failed_logins_from_ip"] == 1


def test_historical_features_reject_invalid_timestamp():
    events = [
        {
            "event_id": "EVENT-1",
            "timestamp": "invalid-timestamp",
            "event_type": "failed_login",
            "username": "admin@example.com",
            "source_ip": "192.0.2.10",
        },
    ]

    with pytest.raises(ValueError):
        calculate_historical_features(events, current_index=0)


def test_historical_features_reject_missing_timestamp():
    events = [
        {
            "event_id": "EVENT-1",
            "event_type": "failed_login",
            "username": "admin@example.com",
            "source_ip": "192.0.2.10",
        },
    ]

    with pytest.raises((ValueError, KeyError)):
        calculate_historical_features(events, current_index=0)


def test_historical_features_skip_events_with_missing_timestamp():
    events = [
        {
            "event_id": "EVENT-1",
            "event_type": "failed_login",
            "username": "admin@example.com",
            "source_ip": "192.0.2.10",
        },
        {
            "event_id": "EVENT-2",
            "timestamp": "2026-11-27T10:05:00Z",
            "event_type": "successful_login",
            "username": "admin@example.com",
            "source_ip": "192.0.2.10",
        },
    ]

    result = calculate_historical_features(events, current_index=1)


    assert result["failed_logins_from_ip"] == 0

def test_historical_features_skip_invalid_timestamps():
    events = [
        {
            "event_id": "EVENT-1",
            "timestamp": "invalid-timestamp",
            "event_type": "failed_login",
            "username": "admin@example.com",
            "source_ip": "192.0.2.10",
        },
        {
            "event_id": "EVENT-2",
            "timestamp": "2026-11-27T10:05:00Z",
            "event_type": "successful_login",
            "username": "admin@example.com",
            "source_ip": "192.0.2.10",
        },
    ]

    result = calculate_historical_features(events, current_index=1)

    assert result["failed_logins_from_ip"] == 0


def test_detect_anomalies_rejects_non_string_event_type():
    events = create_test_events()

    events[0]["event_type"] = None

    with pytest.raises(ValueError):
        detect_anomalies(events)

def test_detect_anomalies_rejects_missing_event_type():
    events = create_test_events()

    del events[0]["event_type"]

    with pytest.raises(ValueError, match="invalid event_type"):
        detect_anomalies(events)

def test_detect_anomalies_rejects_empty_event_type():
    events = create_test_events()

    events[0]["event_type"] = "   "

    with pytest.raises(ValueError, match="invalid event_type"):
        detect_anomalies(events)


def test_detect_anomalies_rejects_non_dictionary_events():
    events = create_test_events()

    events[0] = "invalid event"

    with pytest.raises(TypeError, match="must be a dictionary"):
        detect_anomalies(events)


def test_detect_anomalies_rejects_empty_event_records():
    events = create_test_events()

    events[0] = {}

    with pytest.raises(ValueError, match="invalid event_type"):
        detect_anomalies(events)

def test_detect_anomalies_rejects_missing_timestamp():
    events = create_test_events()

    del events[0]["timestamp"]

    with pytest.raises(ValueError, match="missing a timestamp"):
        detect_anomalies(events)

def test_detect_anomalies_rejects_invalid_timestamp():
    events = create_test_events()
  
    events[0]["timestamp"] = "invalid-timestamp"

    with pytest.raises(ValueError, match="invalid timestamp"):
        detect_anomalies(events)


def test_detect_anomalies_rejects_non_string_timestamp():
    events = create_test_events()

    events[0]["timestamp"] = 12345

    with pytest.raises(TypeError, match="invalid timestamp"):
        detect_anomalies(events)