from datetime import UTC, datetime, timedelta
from typing import Any

CORRELATION_WINDOW_MINUTES = 10


def get_alert_timestamp(
    alert: dict[str, Any],
) -> datetime | None:

    timestamp = alert.get("first_seen") or alert.get("timestamp")

    if not timestamp or not isinstance(timestamp, str):
        return None

    try:
        parsed = datetime.fromisoformat(timestamp)
        

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)

        return parsed.astimezone(UTC)

    except ValueError:
        return None


def share_entity(
    alert_one: dict[str, Any],
    alert_two: dict[str, Any],
) -> bool:

    entity_fields = ["username", "hostname", "source_ip"]

    return any(
        alert_one.get(field)
        and alert_one.get(field) == alert_two.get(field)
        for field in entity_fields
    )


def correlate_alerts(
    alerts: list[dict[str, Any]],
) -> list[dict[str, Any]]:

    incidents = []
    processed = set()

    for index, alert in enumerate(alerts):

        if index in processed:
            continue

        alert_timestamp = get_alert_timestamp(alert)

        if alert_timestamp is None:
            continue

        related_alerts = [alert]
        processed.add(index)

        # Keep expanding the incident while new related alerts are found.
        changed = True

        while changed:
            changed = False

            for other_index, other_alert in enumerate(alerts):

                if other_index in processed:
                    continue

                other_timestamp = get_alert_timestamp(other_alert)

                if other_timestamp is None:
                    continue

                if not share_entity(alert, other_alert) and not any(
                    share_entity(existing, other_alert)
                    for existing in related_alerts
                ):
                    continue

                if abs(other_timestamp - alert_timestamp) > timedelta(
                    minutes=CORRELATION_WINDOW_MINUTES
                ):
                    continue

                related_alerts.append(other_alert)
                processed.add(other_index)
                changed = True

        if len(related_alerts) < 2:
            continue

        incidents.append({
            "incident_id": f"INC-{len(incidents) + 1:04d}",
            "alert_count": len(related_alerts),
            "alerts": related_alerts,
        })

    return incidents