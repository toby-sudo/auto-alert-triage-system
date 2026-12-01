import pytest

from src.normalization.normalizer import (
    normalize_event,
    normalize_timestamp,
    validate_event,
)


def create_valid_event():
    return {
        "event_id": "TEST-001",
        "timestamp": "2026-11-20T09:30:00+05:30",
        "source": " Firewall ",
        "event_type": " FAILED_LOGIN ",
        "source_ip": "198.51.100.10",
        "severity": " HIGH ",
        "message": "Repeated login failures",
    }


def test_normalize_timestamp():
    result = normalize_timestamp(
        "2026-11-20T09:30:00+05:30"
    )

    assert result == "2026-11-20T04:00:00Z"


def test_validate_event_success():
    event = create_valid_event()

    validate_event(event)


def test_validate_event_missing_field():
    event = create_valid_event()
    del event["source_ip"]

    with pytest.raises(ValueError, match="source_ip"):
        validate_event(event)


def test_normalize_event():
    event = create_valid_event()

    result = normalize_event(event)

    assert result["timestamp"] == "2026-11-20T04:00:00Z"
    assert result["source"] == "Firewall"
    assert result["event_type"] == "failed_login"
    assert result["severity"] == "high"


def test_normalize_event_preserves_original():
    event = create_valid_event()
    original_event = event.copy()

    normalize_event(event)

    assert event == original_event