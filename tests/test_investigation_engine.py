import pytest

from src.investigation.engine import generate_investigation


@pytest.mark.parametrize(
    "alert_type",
    [
        "brute_force",
        "password_spray",
        "suspicious_login",
        "malware_detection",
        "network_anomaly",
        "process_anomaly",
    ],
)
def test_generate_investigation_for_supported_alert_types(alert_type):
    alert = {
        "alert_id": "test-alert-001",
        "alert_type": alert_type,
        "severity": "high",
        "description": "Test security alert",
        "username": "test-user",
        "source_ip": "192.0.2.10",
    }

    investigation = generate_investigation(alert)

    assert investigation["alert_id"] == "test-alert-001"
    assert investigation["alert_type"] == alert_type
    assert investigation["severity"] == "high"
    assert investigation["title"]
    assert investigation["assessment"]
    assert investigation["recommended_actions"]
    assert investigation["analyst_review_required"] is True
    assert investigation["generated_by"] == "rule_based_investigation_engine"


def test_investigation_contains_alert_evidence():
    alert = {
        "alert_id": "test-alert-002",
        "alert_type": "brute_force",
        "severity": "high",
        "username": "alice",
        "source_ip": "192.0.2.20",
        "failed_attempts": 5,
    }

    investigation = generate_investigation(alert)

    evidence = {
        item["field"]: item["value"]
        for item in investigation["evidence"]
    }

    assert evidence["username"] == "alice"
    assert evidence["source_ip"] == "192.0.2.20"
    assert evidence["failed_attempts"] == 5


def test_investigation_includes_mitre_mapping():
    alert = {
        "alert_id": "test-alert-003",
        "alert_type": "brute_force",
        "mitre_technique_id": "T1110",
        "mitre_technique_name": "Brute Force",
        "mitre_tactic": "Credential Access",
    }

    investigation = generate_investigation(alert)

    assert investigation["mitre_mapping"] == {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
    }


def test_unknown_alert_type_uses_generic_guidance():
    alert = {
        "alert_id": "test-alert-004",
        "alert_type": "unknown_detection",
    }

    investigation = generate_investigation(alert)

    assert investigation["title"] == "Unclassified security alert"
    assert investigation["recommended_actions"]


def test_missing_alert_type_raises_error():
    with pytest.raises(ValueError):
        generate_investigation({"alert_id": "test-alert-005"})


def test_non_dictionary_alert_raises_error():
    with pytest.raises(TypeError):
        generate_investigation("invalid alert")


def test_investigation_does_not_modify_original_alert():
    alert = {
        "alert_id": "test-alert-006",
        "alert_type": "process_anomaly",
        "matched_patterns": ["-encodedcommand"],
    }

    original_alert = alert.copy()

    generate_investigation(alert)

    assert alert == original_alert
