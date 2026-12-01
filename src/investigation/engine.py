import uuid
from datetime import UTC, datetime
from typing import Any

INVESTIGATION_GUIDANCE = {
    "brute_force": {
        "title": "Possible brute-force attack",
        "assessment": (
            "The detection rule identified repeated failed login attempts "
            "followed by a successful login for the same username and source IP."
        ),
        "actions": [
            "Verify whether the successful login was performed by the legitimate user.",
            "Review authentication logs around the detection time.",
            "Check whether the source IP has generated other security alerts.",
            "Review MFA status and authentication policy for the affected account.",
            "Consider password reset and session revocation if compromise is confirmed.",
        ],
        "limitations": [
            "The detection is based on login-event patterns and does not prove account compromise.",
        ],
    },
    "password_spray": {
        "title": "Possible password-spraying attack",
        "assessment": (
            "The detection rule identified failed login attempts against multiple "
            "distinct accounts from the same source IP within the configured time window."
        ),
        "actions": [
            "Review authentication failures from the source IP.",
            "Identify whether any targeted accounts subsequently authenticated successfully.",
            "Check whether the source IP targeted additional accounts or systems.",
            "Review MFA enforcement and account lockout policies.",
            "Consider blocking the source IP only after validating the activity.",
        ],
        "limitations": [
            "The detector identifies a multi-account login pattern; it does not inspect passwords or prove malicious intent.",
        ],
    },
    "suspicious_login": {
        "title": "Login from a previously unseen IP address",
        "assessment": (
            "The detection rule identified a successful login from an IP address "
            "not previously observed for this username in the available event history."
        ),
        "actions": [
            "Verify the login with the account owner.",
            "Review the login timestamp, source IP and associated authentication events.",
            "Check for unusual activity after the login.",
            "Review MFA and conditional access results if available.",
            "Revoke sessions or reset credentials if unauthorized access is confirmed.",
        ],
        "limitations": [
            "A new IP address can be legitimate, for example when a user changes networks or uses a VPN.",
            "The result depends on the event history available to the detector.",
        ],
    },
    "malware_detection": {
        "title": "Malware detection event reported",
        "assessment": (
            "An incoming security event reported malware activity on a host. "
            "The investigation uses that event as its evidence."
        ),
        "actions": [
            "Review the original endpoint detection alert.",
            "Identify the reported file, process, detection name and file path if available.",
            "Check endpoint telemetry for related process and network activity.",
            "Determine whether the endpoint has been isolated by the security product.",
            "Follow the organization's malware containment and recovery procedures.",
        ],
        "limitations": [
            "This project does not scan files or independently verify malware. It processes events already marked malware_detected.",
        ],
    },
    "network_anomaly": {
        "title": "Suspicious network connection pattern",
        "assessment": (
            "The detection rule identified a network connection to a configured "
            "suspicious destination port."
        ),
        "actions": [
            "Review the source host and destination IP address.",
            "Identify the process responsible for the network connection.",
            "Check firewall, DNS and network monitoring logs for related activity.",
            "Determine whether the destination and port are expected in the environment.",
            "Escalate or restrict the connection only after validating the evidence.",
        ],
        "limitations": [
            "The current rule flags destination port 4444 by default. A port match alone does not prove malicious traffic.",
        ],
    },
    "process_anomaly": {
        "title": "Suspicious process execution pattern",
        "assessment": (
            "The detection rule identified one or more suspicious command-line "
            "patterns in a process execution event."
        ),
        "actions": [
            "Review the complete command line and parent-child process relationship.",
            "Identify the user and host associated with the process.",
            "Check endpoint telemetry for related scripts, files and network connections.",
            "Determine whether the command was part of an approved administrative task.",
            "Contain the host or terminate the process only after validating the activity.",
        ],
        "limitations": [
            "Command-line pattern matches are heuristic and do not independently establish malicious execution.",
        ],
    },
}


EVIDENCE_FIELDS = [
    "event_id",
    "username",
    "hostname",
    "source_ip",
    "destination_ip",
    "destination_port",
    "timestamp",
    "first_seen",
    "last_seen",
    "event_count",
    "failed_attempts",
    "targeted_accounts",
    "targeted_account_count",
    "command_line",
    "matched_patterns",
]


def generate_investigation(alert: dict[str, Any]) -> dict[str, Any]:
    """Generate a structured, rule-based investigation from a SOC alert."""

    if not isinstance(alert, dict):
        raise TypeError("Alert must be a dictionary")

    alert_type = alert.get("alert_type")

    if not isinstance(alert_type, str) or not alert_type.strip():
        raise ValueError("Alert must contain a valid alert_type")

    guidance = INVESTIGATION_GUIDANCE.get(alert_type)

    if guidance is None:
        guidance = {
            "title": "Unclassified security alert",
            "assessment": (
                "No alert-specific investigation guidance is configured "
                "for this alert type."
            ),
            "actions": [
                "Review the original alert and its associated security events.",
                "Identify the affected user, host and source.",
                "Escalate to a security analyst for manual investigation.",
            ],
            "limitations": [
                "This alert type does not yet have dedicated investigation guidance.",
            ],
        }

    evidence = []

    for field in EVIDENCE_FIELDS:
        value = alert.get(field)

        if value is not None and value != "" and value != []:
            evidence.append({
                "field": field,
                "value": value,
            })

    mitre_mapping = None

    if alert.get("mitre_technique_id"):
        mitre_mapping = {
            "technique_id": alert.get("mitre_technique_id"),
            "technique_name": alert.get("mitre_technique_name"),
            "tactic": alert.get("mitre_tactic"),
        }

    return {
        "investigation_id": str(uuid.uuid4()),
        "alert_id": alert.get("alert_id"),
        "alert_type": alert_type,
        "title": guidance["title"],
        "severity": alert.get("severity", "unknown"),
        "summary": alert.get("description", guidance["title"]),
        "assessment": guidance["assessment"],
        "evidence": evidence,
        "mitre_mapping": mitre_mapping,
        "recommended_actions": guidance["actions"].copy(),
        "limitations": guidance["limitations"].copy(),
        "analyst_review_required": True,
        "generated_by": "rule_based_investigation_engine",
        "generated_at": datetime.now(UTC).isoformat(),
    }
