import uuid
from datetime import UTC, datetime, timedelta
from typing import Any


def detect_brute_force(
    events: list[dict[str, Any]],
    threshold: int = 5,
    window_minutes: int = 5,
) -> list[dict[str, Any]]:
    if threshold < 1:
        raise ValueError("Threshold must be at least 1")

    if window_minutes < 1:
        raise ValueError("Window must be at least 1 minute")

    alerts: list[dict[str, Any]] = []

    failed_logins: dict[
        tuple[str, str],
        list[tuple[datetime, int, dict[str, Any]]],
    ] = {}

    successful_logins: dict[
        tuple[str, str],
        list[tuple[datetime, int, dict[str, Any]]],
    ] = {}

    for index, event in enumerate(events):
        event_type = event.get("event_type")

        if event_type not in ("failed_login", "successful_login"):
            continue

        username = event.get("username")
        source_ip = event.get("source_ip")
        timestamp_value = event.get("timestamp")

        if not username or not source_ip or not isinstance(timestamp_value, str):
            continue

        try:
            timestamp = datetime.fromisoformat(
                timestamp_value.replace("Z", "+00:00").replace("z", "+00:00")
            )
        except ValueError:
            continue

        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=UTC)

        key = (username, source_ip)
        event_record = (timestamp, index, event)

        if event_type == "failed_login":
            failed_logins.setdefault(key, []).append(event_record)

        elif event_type == "successful_login":
            successful_logins.setdefault(key, []).append(event_record)
    window = timedelta(minutes=window_minutes)

    for (username, source_ip), login_events in failed_logins.items():
        successful_events = successful_logins.get((username, source_ip), [])

        parsed_events = sorted(login_events, key=lambda item: (item[0], item[1]))
        left = 0

        for right in range(len(parsed_events)):
            while (
                left <= right
                and parsed_events[right][0] - parsed_events[left][0] > window
            ):
                left += 1

            attempts = parsed_events[left:right + 1]

            if len(attempts) < threshold:
                continue

            first_seen = attempts[0][0]
            last_seen = attempts[-1][0]
            last_failure_index = attempts[-1][1]

            successful_after_failures = any(
                (
                    success_time > last_seen
                    or (
                        success_time == last_seen
                        and success_index > last_failure_index
                    )
                )
                and success_time - first_seen <= window
                for success_time, success_index, _ in successful_events
            )

            if not successful_after_failures:
                continue

            alerts.append({
                "alert_id": str(uuid.uuid4()),
                "alert_type": "brute_force",
                "severity": "high",
                "username": username,
                "source_ip": source_ip,
                "event_count": len(attempts),
                "failed_attempts": len(attempts),
                "first_seen": first_seen.isoformat(),
                "last_seen": last_seen.isoformat(),
                "description": (
                    f"Brute force followed by successful login for {username} "
                    f"from {source_ip}: {len(attempts)} failed login attempts "
                    f"within {window_minutes} minutes"
                ),
            })
            break

    return alerts