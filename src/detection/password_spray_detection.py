import uuid
from datetime import UTC, datetime, timedelta
from typing import Any


def create_failed_login(username, source_ip, timestamp):
    return {
        "event_id": f"TEST-{username}",
        "timestamp": timestamp,
        "source": "test",
        "event_type": "failed_login",
        "username": username,
        "source_ip": source_ip,
        "severity": "high",
        "message": "Failed login attempt",
    }

def test_detect_password_spray():
    events = [
        create_failed_login(
            username="user1",
            source_ip="198.51.100.10",
            timestamp="2026-11-24T10:00:00+00:00",
        ),
        create_failed_login(
            username="user2",
            source_ip="198.51.100.10",
            timestamp="2026-11-24T10:01:00+00:00",
        ),
        create_failed_login(
            username="user3",
            source_ip="198.51.100.10",
            timestamp="2026-11-24T10:02:00+00:00",
        ),
        create_failed_login(
            username="user4",
            source_ip="198.51.100.10",
            timestamp="2026-11-24T10:03:00+00:00",
        ),
        create_failed_login(
            username="user5",
            source_ip="198.51.100.10",
            timestamp="2026-11-24T10:04:00+00:00",
        ),
    ]

    alerts = detect_password_spray(events)

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "password_spray"
    assert alerts[0]["source_ip"] == "198.51.100.10"
    assert alerts[0]["targeted_account_count"] == 5
    assert len(alerts[0]["targeted_accounts"]) == 5


def test_does_not_mix_different_source_ips():
    events = [
        create_failed_login(
            username="user1",
            source_ip="198.51.100.10",
            timestamp="2026-11-24T10:00:00+00:00",
        ),
        create_failed_login(
            username="user2",
            source_ip="198.51.100.10",
            timestamp="2026-11-24T10:01:00+00:00",
        ),
        create_failed_login(
            username="user3",
            source_ip="198.51.100.20",
            timestamp="2026-11-24T10:02:00+00:00",
        ),
        create_failed_login(
            username="user4",
            source_ip="198.51.100.20",
            timestamp="2026-11-24T10:03:00+00:00",
        ),
        create_failed_login(
            username="user5",
            source_ip="198.51.100.20",
            timestamp="2026-11-24T10:04:00+00:00",
        ),
    ]

    alerts = detect_password_spray(events)

    assert len(alerts) == 0

def test_repeated_attempts_against_one_account_do_not_trigger_alert():
    events = [
        create_failed_login(
            username="user1",
            source_ip="198.51.100.10",
            timestamp="2026-11-24T10:00:00+00:00",
        ),
        create_failed_login(
            username="user1",
            source_ip="198.51.100.10",
            timestamp="2026-11-24T10:01:00+00:00",
        ),
        create_failed_login(
            username="user1",
            source_ip="198.51.100.10",
            timestamp="2026-11-24T10:02:00+00:00",
        ),
        create_failed_login(
            username="user1",
            source_ip="198.51.100.10",
            timestamp="2026-11-24T10:03:00+00:00",
        ),
        create_failed_login(
            username="user1",
            source_ip="198.51.100.10",
            timestamp="2026-11-24T10:04:00+00:00",
        ),
    ]

    alerts = detect_password_spray(events)

    assert len(alerts) == 0


def test_no_alert_below_threshold():
    events = [
        create_failed_login(
            username="user1",
            source_ip="198.51.100.10",
            timestamp="2026-11-24T10:00:00+00:00",
        ),
        create_failed_login(
            username="user2",
            source_ip="198.51.100.10",
            timestamp="2026-11-24T10:01:00+00:00",
        ),
        create_failed_login(
            username="user3",
            source_ip="198.51.100.10",
            timestamp="2026-11-24T10:02:00+00:00",
        ),
        create_failed_login(
            username="user4",
            source_ip="198.51.100.10",
            timestamp="2026-11-24T10:03:00+00:00",
        ),
    ]

    alerts = detect_password_spray(events)

    assert len(alerts) == 0

def test_no_alert_outside_time_window():
    events = [
        create_failed_login(
            username="user1",
            source_ip="198.51.100.10",
            timestamp="2026-11-24T10:00:00+00:00",
        ),
        create_failed_login(
            username="user2",
            source_ip="198.51.100.10",
            timestamp="2026-11-24T10:03:00+00:00",
        ),
        create_failed_login(
            username="user3",
            source_ip="198.51.100.10",
            timestamp="2026-11-24T10:06:00+00:00",
        ),
        create_failed_login(
            username="user4",
            source_ip="198.51.100.10",
            timestamp="2026-11-24T10:09:00+00:00",
        ),
        create_failed_login(
            username="user5",
            source_ip="198.51.100.10",
            timestamp="2026-11-24T10:12:00+00:00",
        ),
    ]

    alerts = detect_password_spray(events)

    assert len(alerts) == 0



def detect_password_spray(
    events: list[dict[str, Any]],
    threshold: int = 5,
    window_minutes: int = 10,
) -> list[dict[str, Any]]:

    if threshold < 1:
        raise ValueError("Threshold must be at least 1")

    if window_minutes < 1:
        raise ValueError("Window must be at least 1 minute")

    events_by_ip: dict[str, list[tuple[datetime, int, str]]] = {}

    for index, event in enumerate(events):
        if event.get("event_type", "").lower() != "failed_login":
            continue

        username = event.get("username")
        source_ip = event.get("source_ip")
        timestamp = event.get("timestamp")

        if not username or not source_ip or not timestamp:
            continue

        try:
            if isinstance(timestamp, str):
                timestamp = datetime.fromisoformat(timestamp)

            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=UTC)

        except (ValueError, TypeError, AttributeError):
            continue

        events_by_ip.setdefault(source_ip, []).append(
            (timestamp, index, username)
        )

    alerts = []
    window = timedelta(minutes=window_minutes)

    for source_ip, login_events in events_by_ip.items():
        login_events.sort(key=lambda item: (item[0], item[1]))

        for start in range(len(login_events)):
            first_timestamp = login_events[start][0]
            targeted_users = set()

            for end in range(start, len(login_events)):
                timestamp, _, username = login_events[end]

                if timestamp - first_timestamp > window:
                    break

                targeted_users.add(username)

                if len(targeted_users) >= threshold:
                    alerts.append({
                        "alert_id": str(uuid.uuid4()),
                        "alert_type": "password_spray",
                        "severity": "high",
                        "source_ip": source_ip,
                        "targeted_accounts": sorted(targeted_users),
                        "targeted_account_count": len(targeted_users),
                        "event_count": end - start + 1,
                        "first_seen": first_timestamp.isoformat(),
                        "last_seen": timestamp.isoformat(),
                        "description": (
                            f"Possible password spraying from {source_ip}: "
                            f"{len(targeted_users)} distinct accounts "
                            f"received failed login attempts within "
                            f"{window_minutes} minutes"
                        ),
                    })
                    break

            else:
                continue

            break

    return alerts