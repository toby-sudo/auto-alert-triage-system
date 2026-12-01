from src.detection.brute_force_detector import detect_brute_force


def test_detect_brute_force_success():
    events = []

    for attempt in range(5):
        events.append({
            "event_type": "failed_login",
            "username": "admin@example.com",
            "source_ip": "198.51.100.10",
            "timestamp": f"2026-11-22T10:00:0{attempt}Z",
        })

    events.append({
        "event_type": "successful_login",
        "username": "admin@example.com",
        "source_ip": "198.51.100.10",
        "timestamp": "2026-11-22T10:00:05Z",
    })

    alerts = detect_brute_force(events)

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "brute_force"
    assert alerts[0]["severity"] == "high"
    assert alerts[0]["username"] == "admin@example.com"
    assert alerts[0]["source_ip"] == "198.51.100.10"
    assert alerts[0]["failed_attempts"] == 5

def test_no_alert_without_successful_login():
    events = []

    for attempt in range(5):
        events.append({
            "event_type": "failed_login",
            "username": "admin@example.com",
            "source_ip": "198.51.100.10",
            "timestamp": f"2026-11-22T10:00:0{attempt}Z",
        })

    alerts = detect_brute_force(events)

    assert len(alerts) == 0

def test_no_alert_below_threshold():
    events = []

    for attempt in range(4):
        events.append({
            "event_type": "failed_login",
            "username": "admin@example.com",
            "source_ip": "198.51.100.10",
            "timestamp": f"2026-11-22T10:00:0{attempt}Z",
        })

    events.append({
        "event_type": "successful_login",
        "username": "admin@example.com",
        "source_ip": "198.51.100.10",
        "timestamp": "2026-11-22T10:00:05Z",
    })

    alerts = detect_brute_force(events)

    assert len(alerts) == 0

def test_does_not_mix_different_users_and_ips():
    events = []

    for attempt in range(3):
        events.append({
            "event_type": "failed_login",
            "username": "admin@example.com",
            "source_ip": "198.51.100.10",
            "timestamp": f"2026-11-22T10:00:0{attempt}Z",
        })

    for attempt in range(2):
        events.append({
            "event_type": "failed_login",
            "username": "user@example.com",
            "source_ip": "198.51.100.20",
            "timestamp": f"2026-11-22T10:00:0{attempt}Z",
        })

    events.append({
        "event_type": "successful_login",
        "username": "admin@example.com",
        "source_ip": "198.51.100.10",
        "timestamp": "2026-11-22T10:00:05Z",
    })

    alerts = detect_brute_force(events)

    assert len(alerts) == 0

def test_no_alert_outside_time_window():
    events = []

    for attempt in range(5):
        events.append({
            "event_type": "failed_login",
            "username": "admin@example.com",
            "source_ip": "198.51.100.10",
            "timestamp": f"2026-11-22T10:0{attempt * 2}:00Z",
        })

    events.append({
        "event_type": "successful_login",
        "username": "admin@example.com",
        "source_ip": "198.51.100.10",
        "timestamp": "2026-11-22T10:09:00Z",
    })

    alerts = detect_brute_force(events)

    assert len(alerts) == 0

def test_no_alert_when_success_occurs_before_failures():
    events = [{
        "event_type": "successful_login",
        "username": "admin@example.com",
        "source_ip": "198.51.100.10",
        "timestamp": "2026-11-22T10:00:00Z",
    }]

    for attempt in range(5):
        events.append({
            "event_type": "failed_login",
            "username": "admin@example.com",
            "source_ip": "198.51.100.10",
            "timestamp": f"2026-11-22T10:00:0{attempt + 1}Z",
        })

    alerts = detect_brute_force(events)

    assert len(alerts) == 0
def test_detect_brute_force_with_identical_timestamps():
    events = []

    for _ in range(5):
        events.append({
            "event_type": "failed_login",
            "username": "admin@example.com",
            "source_ip": "198.51.100.10",
            "timestamp": "2026-11-22T10:00:00Z",
        })

    events.append({
        "event_type": "successful_login",
        "username": "admin@example.com",
        "source_ip": "198.51.100.10",
        "timestamp": "2026-11-22T10:00:00Z",
    })

    alerts = detect_brute_force(events)

    assert len(alerts) == 1