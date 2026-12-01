
from src.correlation.mitre_mapping import map_alert_to_mitre


def test_map_brute_force_alert():
    alert = {
        "alert_type": "brute_force",
        "severity": "high",
    }

    result = map_alert_to_mitre(alert)

    assert result["mitre_technique_id"] == "T1110"
    assert result["mitre_technique_name"] == "Brute Force"
    assert result["mitre_tactic"] == "Credential Access"


def test_map_password_spray_alert():
    alert = {
        "alert_type": "password_spray",
        "severity": "high",
    }

    result = map_alert_to_mitre(alert)

    assert result["mitre_technique_id"] == "T1110.003"
    assert result["mitre_technique_name"] == "Password Spraying"


def test_map_powershell_process_anomaly():
    alert = {
        "alert_type": "process_anomaly",
        "severity": "high",
        "matched_patterns": ["-encodedcommand"],
    }

    result = map_alert_to_mitre(alert)

    assert result["mitre_technique_id"] == "T1059.001"
    assert result["mitre_technique_name"] == "PowerShell"
    assert result["mitre_tactic"] == "Execution"


def test_unmapped_script_host_process_anomaly():
    alert = {
        "alert_type": "process_anomaly",
        "severity": "high",
        "matched_patterns": ["wscript.exe"],
    }

    result = map_alert_to_mitre(alert)

    assert result["mitre_technique_id"] is None
    assert result["mitre_technique_name"] is None
    assert result["mitre_tactic"] is None