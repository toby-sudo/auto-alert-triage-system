import uuid
from typing import Any


def detect_suspicious_login(
    events: list[dict[str, Any]],
) -> list[dict[str, Any]]:

    known_ips: dict[str, set[str]] = {}
    alerts = []

    for event in events:

        if event.get("event_type", "").lower() != "successful_login":
            continue

        username = event.get("username")
        source_ip = event.get("source_ip")

        if not username or not source_ip:
            continue

        if username not in known_ips:
            known_ips[username] = set()

        if source_ip not in known_ips[username]:

            if known_ips[username]:
                alert = {
                    "alert_id": str(uuid.uuid4()),
                    "alert_type": "suspicious_login",
                    "severity": "medium",
                    "username": username,
                    "source_ip": source_ip,
                    "event_id": event.get("event_id"),
                    "timestamp": event.get("timestamp"),
                    "description": (
                        f"User {username} logged in from a new "
                        f"IP address: {source_ip}"
                    ),
                }

                alerts.append(alert)

            known_ips[username].add(source_ip)

    return alerts