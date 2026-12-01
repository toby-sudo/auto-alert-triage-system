import uuid
from typing import Any

SUSPICIOUS_COMMAND_PATTERNS = [
    "-encodedcommand",
    "-enc ",
    "-windowstyle hidden",
    "wscript.exe",
    "cscript.exe",
]

def detect_process_anomalies(
    events: list[dict[str, Any]],
) -> list[dict[str, Any]]:

    alerts = []

    for event in events:

        if event.get("event_type", "").lower() != "process_execution":
            continue

        command_line = event.get("command_line", "")

        if not isinstance(command_line, str):
            continue

        normalized_command = command_line.lower()

        matched_patterns = [
            pattern
            for pattern in SUSPICIOUS_COMMAND_PATTERNS
            if pattern in normalized_command
        ]

        if not matched_patterns:
            continue

        alert = {
            "alert_id": str(uuid.uuid4()),
            "alert_type": "process_anomaly",
            "severity": "high",
            "event_id": event.get("event_id"),
            "username": event.get("username"),
            "hostname": event.get("hostname"),
            "source_ip": event.get("source_ip"),
            "command_line": command_line,
            "matched_patterns": matched_patterns,
            "timestamp": event.get("timestamp"),
            "description": (
                f"Suspicious process execution detected on "
                f"{event.get('hostname') or 'unknown host'}"
            ),
        }

        alerts.append(alert)

    return alerts
