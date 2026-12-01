import pytest

from src.detection.password_spray_detection import detect_password_spray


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
            "user1", "198.51.100.10", "2026-11-24T10:00:00+00:00"
        ),
        create_failed_login(
            "user2", "198.51.100.10", "2026-11-24T10:01:00+00:00"
        ),
        create_failed_login(
            "user3", "198.51.100.10", "2026-11-24T10:02:00+00:00"
        ),
        create_failed_login(
            "user4", "198.51.100.10", "2026-11-24T10:03:00+00:00"
        ),
        create_failed_login(
            "user5", "198.51.100.10", "2026-11-24T10:04:00+00:00"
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
            "user1", "198.51.100.10", "2026-11-24T10:00:00+00:00"
        ),
        create_failed_login(
            "user2", "198.51.100.10", "2026-11-24T10:01:00+00:00"
        ),
        create_failed_login(
            "user3", "198.51.100.20", "2026-11-24T10:02:00+00:00"
        ),
        create_failed_login(
            "user4", "198.51.100.20", "2026-11-24T10:03:00+00:00"
        ),
        create_failed_login(
            "user5", "198.51.100.20", "2026-11-24T10:04:00+00:00"
        ),
    ]

    alerts = detect_password_spray(events)

    assert len(alerts) == 0

def test_repeated_attempts_against_one_account_do_not_trigger_alert():
    events = [
        create_failed_login(
            "user1", "198.51.100.10", "2026-11-24T10:00:00+00:00"
        ),
        create_failed_login(
            "user1", "198.51.100.10", "2026-11-24T10:01:00+00:00"
        ),
        create_failed_login(
            "user1", "198.51.100.10", "2026-11-24T10:02:00+00:00"
        ),
        create_failed_login(
            "user1", "198.51.100.10", "2026-11-24T10:03:00+00:00"
        ),
        create_failed_login(
            "user1", "198.51.100.10", "2026-11-24T10:04:00+00:00"
        ),
    ]

    alerts = detect_password_spray(events)

    assert len(alerts) == 0

def test_no_alert_below_threshold():
    events = [
        create_failed_login(
            "user1", "198.51.100.10", "2026-11-24T10:00:00+00:00"
        ),
        create_failed_login(
            "user2", "198.51.100.10", "2026-11-24T10:01:00+00:00"
        ),
        create_failed_login(
            "user3", "198.51.100.10", "2026-11-24T10:02:00+00:00"
        ),
        create_failed_login(
            "user4", "198.51.100.10", "2026-11-24T10:03:00+00:00"
        ),
    ]

    alerts = detect_password_spray(events)

    assert len(alerts) == 0


def test_no_alert_outside_time_window():
    events = [
        create_failed_login(
            "user1", "198.51.100.10", "2026-11-24T10:00:00+00:00"
        ),
        create_failed_login(
            "user2", "198.51.100.10", "2026-11-24T10:03:00+00:00"
        ),
        create_failed_login(
            "user3", "198.51.100.10", "2026-11-24T10:06:00+00:00"
        ),
        create_failed_login(
            "user4", "198.51.100.10", "2026-11-24T10:09:00+00:00"
        ),
        create_failed_login(
            "user5", "198.51.100.10", "2026-11-24T10:12:00+00:00"
        ),
    ]

    alerts = detect_password_spray(events)

    assert len(alerts) == 0

def test_invalid_threshold():
    with pytest.raises(ValueError, match="Threshold must be at least 1"):
        detect_password_spray([], threshold=0)

def test_invalid_window():
    with pytest.raises(ValueError, match="Window must be at least 1 minute"):
        detect_password_spray([], window_minutes=0)