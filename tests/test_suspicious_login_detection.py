from src.detection.suspicious_login_detection import (
    detect_suspicious_login,
)


def create_login_event(
    username: str,
    source_ip: str,
    event_type: str = "successful_login",
) -> dict:
    return {
        "event_id": f"EVENT-{username}-{source_ip}",
        "event_type": event_type,
        "username": username,
        "source_ip": source_ip,
        "timestamp": "2026-11-25T10:00:00Z",
    }


def test_first_login_does_not_generate_alert():
    events = [
        create_login_event("user1@example.com", "192.0.2.10")
    ]

    alerts = detect_suspicious_login(events)

    assert alerts == []


def test_same_ip_does_not_generate_alert():
    events = [
        create_login_event("user1@example.com", "192.0.2.10"),
        create_login_event("user1@example.com", "192.0.2.10"),
    ]

    alerts = detect_suspicious_login(events)

    assert alerts == []


def test_new_ip_generates_suspicious_login_alert():
    events = [
        create_login_event("user1@example.com", "192.0.2.10"),
        create_login_event("user1@example.com", "192.0.2.20"),
    ]

    alerts = detect_suspicious_login(events)

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "suspicious_login"
    assert alerts[0]["severity"] == "medium"
    assert alerts[0]["username"] == "user1@example.com"
    assert alerts[0]["source_ip"] == "192.0.2.20"


def test_different_users_have_separate_ip_histories():
    events = [
        create_login_event("user1@example.com", "192.0.2.10"),
        create_login_event("user2@example.com", "192.0.2.20"),
    ]

    alerts = detect_suspicious_login(events)

    assert alerts == []


def test_failed_login_is_ignored():
    events = [
        create_login_event(
            "user1@example.com",
            "192.0.2.10",
            "failed_login",
        )
    ]

    alerts = detect_suspicious_login(events)

    assert alerts == []