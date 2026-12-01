
MITRE_ATTACK_MAPPING = {
    "brute_force": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
    },
    "password_spray": {
        "technique_id": "T1110.003",
        "technique_name": "Password Spraying",
        "tactic": "Credential Access",
    },
    
}

def map_alert_to_mitre(alert: dict) -> dict:
    alert_type = alert.get("alert_type")

    mapping = MITRE_ATTACK_MAPPING.get(alert_type)

    # Map only confirmed PowerShell-related command patterns.
    if alert_type == "process_anomaly":
        matched_patterns = alert.get("matched_patterns", [])

        powershell_patterns = {
            "-encodedcommand",
            "-enc ",
            "-windowstyle hidden",
        }

        if powershell_patterns.intersection(matched_patterns):
            mapping = {
                "technique_id": "T1059.001",
                "technique_name": "PowerShell",
                "tactic": "Execution",
            }

    if mapping is None:
        return {
            **alert,
            "mitre_technique_id": None,
            "mitre_technique_name": None,
            "mitre_tactic": None,
        }

    return {
        **alert,
        "mitre_technique_id": mapping["technique_id"],
        "mitre_technique_name": mapping["technique_name"],
        "mitre_tactic": mapping["tactic"],
    }