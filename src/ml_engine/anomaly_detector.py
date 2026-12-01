
from datetime import UTC, datetime, timedelta
from typing import Any

import pandas as pd
from sklearn.ensemble import IsolationForest

FEATURE_COLUMNS = [
    "is_failed_login",
    "is_successful_login",
    "is_network_connection",
    "is_process_execution",
    "is_malware_detected",
    "failed_logins_from_ip",
    "usernames_targeted_by_ip",
    "source_ips_used_by_user",
    "event_types_seen_from_ip",
]


def parse_event_timestamp(timestamp: str | datetime) -> datetime:
    """
    Parse an event timestamp and convert it to UTC.
    """

    if isinstance(timestamp, str):
        try:
            timestamp = datetime.fromisoformat(timestamp)
        except ValueError as error:
            raise ValueError("Invalid event timestamp") from error

    elif not isinstance(timestamp, datetime):
        raise TypeError(
            "Invalid event timestamp: unsupported type"
        )

    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=UTC)

    return timestamp.astimezone(UTC)


def calculate_historical_features(
    events: list[dict[str, Any]],
    current_index: int,
    window_minutes: int = 10,
) -> dict[str, int]:
    """
    Calculate activity features using events that occurred
    before the current event within the configured time window.
    """

    if window_minutes < 1:
        raise ValueError("Window minutes must be at least 1")

    if not 0 <= current_index < len(events):
        raise IndexError(
            "Current index is outside the events list"
        )

    current_event = events[current_index]

    if current_event.get("timestamp") is None:
        raise ValueError(
            "Current event is missing a timestamp"
        )

    try:
        current_timestamp = parse_event_timestamp(
            current_event["timestamp"]
        )
    except TypeError as error:
        raise TypeError(
            "Current event has an invalid timestamp"
        ) from error

    except ValueError as error:
        raise ValueError(
            "Current event has an invalid timestamp"
        ) from error

    window_start = current_timestamp - timedelta(
        minutes=window_minutes
    )

    historical_events = []

    for previous_index, previous_event in enumerate(events):

        if previous_index == current_index:
            continue

        previous_raw_timestamp = previous_event.get("timestamp")

        if previous_raw_timestamp is None:
            continue

        try:
            previous_timestamp = parse_event_timestamp(
                previous_raw_timestamp
            )
        except (ValueError, TypeError):
            continue

        if window_start <= previous_timestamp < current_timestamp:
            historical_events.append(previous_event)

    source_ip = current_event.get("source_ip")
    username = current_event.get("username")

    ip_events = [
        event
        for event in historical_events
        if source_ip and event.get("source_ip") == source_ip
    ]

    user_events = [
        event
        for event in historical_events
        if username and event.get("username") == username
    ]

    return {
        "failed_logins_from_ip": sum(
            event.get("event_type", "").lower() == "failed_login"
            for event in ip_events
        ),
        "usernames_targeted_by_ip": len({
            event.get("username")
            for event in ip_events
            if event.get("username")
        }),
        "source_ips_used_by_user": len({
            event.get("source_ip")
            for event in user_events
            if event.get("source_ip")
        }),
        "event_types_seen_from_ip": len({
            event.get("event_type", "").lower()
            for event in ip_events
            if event.get("event_type")
        }),
    }


def detect_anomalies(
    events: list[dict[str, Any]],
    contamination: float = 0.1,
) -> list[dict[str, Any]]:
    """
    Identify unusual security activity using Isolation Forest.
    """

    if not 0 < contamination <= 0.5:
        raise ValueError(
            "Contamination must be greater than 0 and at most 0.5"
        )

    if len(events) < 5:
        return []

    # Validate all event records before feature extraction.
    for current_index, event in enumerate(events):

        if not isinstance(event, dict):
            raise TypeError(
                f"Event at index {current_index} must be a dictionary"
            )

        event_type = event.get("event_type")

        if not isinstance(event_type, str) or not event_type.strip():
            raise ValueError(
                f"Event at index {current_index} has an invalid event_type"
            )

    records = []

    for current_index, event in enumerate(events):

        event_type = event["event_type"].strip().lower()

        historical_features = calculate_historical_features(
            events,
            current_index,
        )

        records.append({
            "is_failed_login": int(
                event_type == "failed_login"
            ),
            "is_successful_login": int(
                event_type == "successful_login"
            ),
            "is_network_connection": int(
                event_type == "network_connection"
            ),
            "is_process_execution": int(
                event_type == "process_execution"
            ),
            "is_malware_detected": int(
                event_type == "malware_detected"
            ),
            **historical_features,
        })

    features = pd.DataFrame(
        records,
        columns=FEATURE_COLUMNS,
    )

    model = IsolationForest(
        contamination=contamination,
        random_state=42,
    )

    predictions = model.fit_predict(features)
    scores = model.decision_function(features)

    anomalies = []

    for index, prediction in enumerate(predictions):

        if prediction == -1:
            anomalies.append({
                "event_id": events[index].get("event_id"),
                "event_type": events[index].get("event_type"),
                "username": events[index].get("username"),
                "source_ip": events[index].get("source_ip"),
                "hostname": events[index].get("hostname"),
                "anomaly_score": float(scores[index]),
                "detection_method": "isolation_forest",
                "description": (
                    "Unusual security event pattern identified "
                    "by the machine-learning model"
                ),
            })

    return anomalies
