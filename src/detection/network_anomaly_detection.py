import uuid
from typing import Any


def detect_network_anomalies(
    events: list[dict[str, Any]],
    suspicious_ports: set[int] | None = None,
) -> list[dict[str, Any]]:

    if suspicious_ports is None:
        suspicious_ports = {4444}

    alerts = []

    for event in events:

        if event.get("event_type", "").lower() != "network_connection":
            continue

        destination_port = event.get("destination_port")

        if destination_port not in suspicious_ports:
            continue

        alert = {
            "alert_id": str(uuid.uuid4()),
            "alert_type": "network_anomaly",
            "severity": "high",
            "event_id": event.get("event_id"),
            "hostname": event.get("hostname"),
            "source_ip": event.get("source_ip"),
            "destination_ip": event.get("destination_ip"),
            "destination_port": destination_port,
            "timestamp": event.get("timestamp"),
            "description": (
                f"Unusual network connection detected from "
                f"{event.get('hostname') or 'unknown host'} "
                f"to {event.get('destination_ip')} "
                f"on suspicious port {destination_port}"
            ),
        }

        alerts.append(alert)

    return alerts
