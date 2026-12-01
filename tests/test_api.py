import pytest
from fastapi.testclient import TestClient

from src.ingestion.api import (
    alert_store,
    app,
    event_store,
    incident_store,
    investigation_store,
    ml_finding_store,
)

client = TestClient(app)


@pytest.fixture(autouse=True)
def clear_event_store():
    event_store.clear()
    alert_store.clear()
    incident_store.clear()
    investigation_store.clear()
    ml_finding_store.clear()

    yield

    event_store.clear()
    alert_store.clear()
    incident_store.clear()
    investigation_store.clear()
    ml_finding_store.clear()


def create_test_event():
    return {
        "event_id": "API-TEST-001",
        "timestamp": "2026-11-20T09:30:00+05:30",
        "source": " Firewall ",
        "event_type": " FAILED_LOGIN ",
        "username": "admin@example.com",
        "hostname": "SERVER-01",
        "source_ip": "198.51.100.10",
        "severity": " HIGH ",
        "message": "Repeated login failures",
        "additional_data": {},
    }


def test_health_check():
    response = client.get("/")

    assert response.status_code == 200
    assert response.json()["status"] == "running"


def test_submit_event():
    response = client.post(
        "/api/v1/events",
        json=create_test_event(),
    )

    assert response.status_code == 201
    assert response.json()["event_id"] == "API-TEST-001"


def test_retrieve_normalized_event():
    client.post(
        "/api/v1/events",
        json=create_test_event(),
    )

    response = client.get("/api/v1/events")

    assert response.status_code == 200

    data = response.json()
    event = data["events"][0]

    assert data["total_events"] == 1
    assert event["timestamp"] == "2026-11-20T04:00:00Z"
    assert event["source"] == "Firewall"
    assert event["event_type"] == "failed_login"
    assert event["severity"] == "high"


def test_reject_event_missing_source_ip():
    event = create_test_event()
    del event["source_ip"]

    response = client.post(
        "/api/v1/events",
        json=event,
    )

    assert response.status_code == 422
    assert len(event_store) == 0

def test_brute_force_alert_generated_through_api():
    base_event = create_test_event()

    # Send five failed login events.
    for attempt in range(5):
        event = base_event.copy()
        event["event_id"] = f"FAILED-{attempt + 1}"
        event["event_type"] = "failed_login"

        response = client.post(
            "/api/v1/events",
            json=event,
        )

        assert response.status_code == 201

    # Send one successful login from the same user and IP.
    successful_event = base_event.copy()
    successful_event["event_id"] = "SUCCESS-001"
    successful_event["event_type"] = "successful_login"
    successful_event["severity"] = "high"
    successful_event["message"] = "Successful login after repeated failures"

    response = client.post(
        "/api/v1/events",
        json=successful_event,
    )

    assert response.status_code == 201

    data = response.json()

    assert data["total_events"] == 6
    assert data["total_alerts"] == 1
    assert len(data["generated_alerts"]) == 1

    alert = data["generated_alerts"][0]

    assert alert["alert_type"] == "brute_force"
    assert alert["username"] == "admin@example.com"
    assert alert["source_ip"] == "198.51.100.10"
        # Verify that an investigation was automatically generated.
    assert len(investigation_store) == 1

    investigation = investigation_store[0]

    assert investigation["alert_type"] == "brute_force"
    assert investigation["generated_by"] == (
        "rule_based_investigation_engine"
    )
    assert investigation["analyst_review_required"] is True

    # Verify that the investigation is available through the API.
    response = client.get("/api/v1/investigations")

    assert response.status_code == 200

    data = response.json()

    assert data["total_investigations"] == 1
    assert data["investigations"][0]["alert_type"] == "brute_force"



def test_password_spray_alert_generated_through_api():
    base_event = create_test_event()

    # Send failed login events for five different accounts.
    for attempt in range(5):
        event = base_event.copy()
        event["event_id"] = f"SPRAY-{attempt + 1}"
        event["timestamp"] = (
            f"2026-11-20T09:3{attempt}:00+05:30"
        )
        event["username"] = f"user{attempt + 1}@example.com"
        event["source_ip"] = "203.0.113.50"
        event["event_type"] = "failed_login"

        response = client.post(
            "/api/v1/events",
            json=event,
        )

        assert response.status_code == 201

    data = response.json()

    assert data["total_events"] == 5
    assert data["total_alerts"] == 1
    assert len(data["generated_alerts"]) == 1

    alert = data["generated_alerts"][0]

    assert alert["alert_type"] == "password_spray"
    assert alert["severity"] == "high"
    assert alert["source_ip"] == "203.0.113.50"
    assert alert["targeted_account_count"] == 5
    assert len(alert["targeted_accounts"]) == 5
def test_network_anomaly_alert_generated_through_api():
    event = create_test_event()
    event["event_id"] = "NET-TEST-001"
    event["event_type"] = "network_connection"
    event["source_ip"] = "10.0.0.15"
    event["destination_ip"] = "198.51.100.25"
    event["destination_port"] = 4444
    event["message"] = "Unusual network connection"

    response = client.post(
        "/api/v1/events",
        json=event,
    )

    assert response.status_code == 201

    data = response.json()

    assert data["total_events"] == 1
    assert data["total_alerts"] == 1
    assert len(data["generated_alerts"]) == 1

    alert = data["generated_alerts"][0]

    assert alert["alert_type"] == "network_anomaly"
    assert alert["severity"] == "high"
    assert alert["destination_port"] == 4444
    assert alert["destination_ip"] == "198.51.100.25"




def test_process_anomaly_alert_generated_through_api():
    event = create_test_event()
    event["event_id"] = "PROC-TEST-001"
    event["event_type"] = "process_execution"
    event["command_line"] = (
        "powershell.exe -EncodedCommand ABC123"
    )
    event["message"] = "Suspicious PowerShell execution"

    response = client.post(
        "/api/v1/events",
        json=event,
    )

    assert response.status_code == 201

    data = response.json()

    assert data["total_events"] == 1
    assert data["total_alerts"] == 1
    assert len(data["generated_alerts"]) == 1

    alert = data["generated_alerts"][0]

    assert alert["alert_type"] == "process_anomaly"
    assert alert["severity"] == "high"
    assert alert["event_id"] == "PROC-TEST-001"
    assert "-encodedcommand" in alert["matched_patterns"]


def test_related_alerts_are_grouped_into_incident():
    base_event = create_test_event()

    # First malware event.
    first_event = base_event.copy()
    first_event["event_id"] = "MALWARE-001"
    first_event["event_type"] = "malware_detected"
    first_event["timestamp"] = "2026-11-20T09:30:00+05:30"
    first_event["message"] = "Malware detected"

    response = client.post(
        "/api/v1/events",
        json=first_event,
    )

    assert response.status_code == 201

    # Second malware event on the same host and IP,
    # five minutes after the first event.
    second_event = base_event.copy()
    second_event["event_id"] = "MALWARE-002"
    second_event["event_type"] = "malware_detected"
    second_event["timestamp"] = "2026-11-20T09:35:00+05:30"
    second_event["message"] = "Another malware detection"

    response = client.post(
        "/api/v1/events",
        json=second_event,
    )

    assert response.status_code == 201

    # Retrieve incidents.
    response = client.get("/api/v1/incidents")

    assert response.status_code == 200

    data = response.json()

    assert data["total_incidents"] == 1

    incident = data["incidents"][0]

    assert incident["alert_count"] == 2
    assert len(incident["alerts"]) == 2
