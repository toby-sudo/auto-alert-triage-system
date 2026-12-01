from datetime import UTC, datetime
from typing import Any


class NormalizationError(ValueError):
    """Raised when a security event cannot be normalized."""


def normalize_timestamp(timestamp: str | datetime) -> str:
    """
    Convert timestamps into a consistent UTC ISO 8601 format.
    """

    if isinstance(timestamp, str):
        value = timestamp.strip()
        if not value:
            raise NormalizationError("Timestamp cannot be empty")
        try:
                        timestamp = datetime.fromisoformat(value)
        except ValueError as error:
            raise NormalizationError(
                f"Invalid timestamp: {timestamp!r}"
            ) from error
    elif not isinstance(timestamp, datetime):
        raise NormalizationError(
            "Timestamp must be a string or datetime"
        )

    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=UTC)

    timestamp = timestamp.astimezone(UTC)

    return timestamp.isoformat().replace("+00:00", "Z")
if __name__ == "__main__":
    result = normalize_timestamp(
        "2026-11-20T09:30:00+05:30"
    )

    print(result)

def validate_event(event: dict[str, Any]) -> None:
    """
    Check whether a security event contains required fields.
    """

    required_fields = [
        "event_id",
        "timestamp",
        "source",
        "event_type",
        "source_ip",
        "severity",
        "message",
    ]

    missing_fields = [
        field
        for field in required_fields
        if field not in event or event[field] is None
    ]

    if missing_fields:
        raise NormalizationError(
            f"Missing required event fields: {missing_fields}"
        )

def normalize_event(event: dict[str, Any]) -> dict[str, Any]:
    """
    Validate and normalize a security event.
    """

    validate_event(event)

    normalized_event = event.copy()

    normalized_event["timestamp"] = normalize_timestamp(
        normalized_event["timestamp"]
    )

    for field in ("event_type", "severity", "source"):
        value = normalized_event[field]
        if not isinstance(value, str):
            raise NormalizationError(f"{field} must be a string")
        normalized_event[field] = value.strip()

    if not normalized_event["event_type"]:
        raise NormalizationError("event_type cannot be empty")
    if not normalized_event["severity"]:
        raise NormalizationError("severity cannot be empty")
    if not normalized_event["source"]:
        raise NormalizationError("source cannot be empty")

    normalized_event["event_type"] = normalized_event["event_type"].lower()
    normalized_event["severity"] = normalized_event["severity"].lower()

    return normalized_event


if __name__ == "__main__":
    result = normalize_timestamp(
        "2026-11-20T09:30:00+05:30"
    )

    print(result)

    test_event = {
        "event_id": "TEST-002",
        "timestamp": "2026-11-20T04:00:00Z",
        "source": "Firewall",
        "event_type": "blocked_connection",
        "severity": "low",
        "message": "Connection blocked"
    }
    valid_event = {
        "event_id": "TEST-003",
        "timestamp": "2026-11-20T09:30:00+05:30",
        "source": " Firewall ",
        "event_type": " FAILED_LOGIN ",
        "source_ip": "198.51.100.10",
        "severity": " HIGH ",
        "message": "Repeated login failures"
    }

    result = normalize_event(valid_event)

    print("\nNormalized Event:")
    print(result)

    try:
        validate_event(test_event)
    except ValueError as error:
        print(error)