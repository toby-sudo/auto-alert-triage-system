
from src.detection.network_anomaly_detection import (
    detect_network_anomalies,
)


def create_network_event(
    destination_port: int = 4444,
) -> dict:
    return {
        "event_id": "NET-001",
        "event_type": "network_connection",
        "username": "analyst@example.com",
        "hostname": "workstation-01",
        "source_ip": "192.0.2.50",
        "destination_ip": "198.51.100.20",
        "destination_port": destination_port,
        "timestamp": "2026-11-25T10:00:00Z",
    }


def test_detect_suspicious_network_port():
    events = [create_network_event(4444)]

    alerts = detect_network_anomalies(events)

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "network_anomaly"
    assert alerts[0]["severity"] == "high"
    assert alerts[0]["destination_port"] == 4444
    assert alerts[0]["hostname"] == "workstation-01"


def test_ignore_normal_network_port():
    events = [create_network_event(443)]

    alerts = detect_network_anomalies(events)

    assert alerts == []


def test_detect_custom_suspicious_port():
    events = [create_network_event(9000)]

    alerts = detect_network_anomalies(
        events,
        suspicious_ports={9000},
    )

    assert len(alerts) == 1
    assert alerts[0]["destination_port"] == 9000


def test_ignore_non_network_events():
    event = create_network_event(4444)
    event["event_type"] = "successful_login"

    alerts = detect_network_anomalies([event])

    assert alerts == []


def test_detect_multiple_suspicious_connections():
    events = [
        create_network_event(4444),
        {
            **create_network_event(4444),
            "event_id": "NET-002",
            "hostname": "workstation-02",
        },
    ]

    alerts = detect_network_anomalies(events)

    assert len(alerts) == 2


def test_empty_event_list():
    alerts = detect_network_anomalies([])

    assert alerts == []
