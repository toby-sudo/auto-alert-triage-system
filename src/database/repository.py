from typing import Any

from pymongo import ASCENDING

from src.database.mongodb import (
    alerts_collection,
    events_collection,
    incidents_collection,
    investigations_collection,
    ml_findings_collection,
)


def initialize_database() -> None:
    """Create indexes for efficient SOC data retrieval."""

    events_collection.create_index(
        [("event_id", ASCENDING)],
        unique=True,
    )

    alerts_collection.create_index(
        [("alert_id", ASCENDING)],
        sparse=True,
    )

    incidents_collection.create_index(
        [("incident_id", ASCENDING)],
        sparse=True,
    )

    ml_findings_collection.create_index(
        [("event_id", ASCENDING)],
    )

    investigations_collection.create_index(
        [("investigation_id", ASCENDING)],
        unique=True,
    )


def save_event(event: dict[str, Any]) -> None:
    """Save a security event to MongoDB."""

    events_collection.insert_one(event.copy())


def get_all_events() -> list[dict[str, Any]]:
    """Retrieve all security events."""

    return list(events_collection.find({}, {"_id": 0}))


def save_alert(alert: dict[str, Any]) -> None:
    """Save a security alert to MongoDB."""

    alerts_collection.insert_one(alert.copy())


def get_all_alerts() -> list[dict[str, Any]]:
    """Retrieve all security alerts."""

    return list(alerts_collection.find({}, {"_id": 0}))


def save_incidents(incidents: list[dict[str, Any]]) -> None:
    """Replace stored incidents with the latest correlated incidents."""

    incidents_collection.delete_many({})

    if incidents:
        incidents_collection.insert_many([incident.copy() for incident in incidents])


def get_all_incidents() -> list[dict[str, Any]]:
    """Retrieve all correlated incidents."""

    return list(incidents_collection.find({}, {"_id": 0}))


def save_ml_finding(finding: dict[str, Any]) -> None:
    """Save an ML anomaly finding to MongoDB."""

    ml_findings_collection.insert_one(finding.copy())


def get_all_ml_findings() -> list[dict[str, Any]]:
    """Retrieve all ML anomaly findings."""

    return list(ml_findings_collection.find({}, {"_id": 0}))


def save_investigation(investigation: dict[str, Any]) -> None:
    """Save an AI-assisted investigation to MongoDB."""

    investigations_collection.insert_one(investigation.copy())


def get_all_investigations() -> list[dict[str, Any]]:
    """Retrieve all stored investigations."""

    return list(investigations_collection.find({}, {"_id": 0}))


def update_investigation(investigation: dict[str, Any]) -> bool:
    """Update an existing investigation in MongoDB."""

    investigation_id = investigation.get("investigation_id")

    if not investigation_id:
        raise ValueError("Investigation must contain an investigation_id")

    result = investigations_collection.update_one(
        {"investigation_id": investigation_id},
        {"$set": investigation.copy()},
    )

    return result.matched_count > 0
