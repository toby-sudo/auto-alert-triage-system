
import os
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from src.ai_engine.investigation_ai import generate_ai_investigation
from src.correlation.alert_correlation import correlate_alerts
from src.correlation.mitre_mapping import map_alert_to_mitre
from src.detection.brute_force_detector import detect_brute_force
from src.detection.malware_detection import detect_malware
from src.detection.network_anomaly_detection import detect_network_anomalies
from src.detection.password_spray_detection import detect_password_spray
from src.detection.process_anomaly_detection import detect_process_anomalies
from src.detection.suspicious_login_detection import detect_suspicious_login
from src.investigation.engine import generate_investigation
from src.ml_engine.anomaly_detector import detect_anomalies
from src.normalization.normalizer import normalize_event

load_dotenv()

STORAGE_BACKEND = os.getenv("SOC_STORAGE_BACKEND", "memory").lower()

if STORAGE_BACKEND not in {"memory", "mongodb"}:
    raise RuntimeError(
        "SOC_STORAGE_BACKEND must be either 'memory' or 'mongodb'"
    )


@asynccontextmanager
async def lifespan(_: FastAPI):
    initialize_storage()
    yield


app = FastAPI(
    title="AI-Powered SOC Alert Triage API",
    description="Real-time security event ingestion service",
    version="1.0.0",
    lifespan=lifespan,
)


# In-memory stores act as application caches.
event_store: list[dict] = []
alert_store: list[dict] = []
incident_store: list[dict] = []
ml_finding_store: list[dict] = []
investigation_store: list[dict] = []


def initialize_storage() -> None:
    """Initialize MongoDB and load persisted records when enabled."""

    if STORAGE_BACKEND == "memory":
        return

    from src.database.repository import (
        get_all_alerts,
        get_all_events,
        get_all_incidents,
        get_all_investigations,
        get_all_ml_findings,
        initialize_database,
    )

    initialize_database()

    event_store.extend(get_all_events())
    alert_store.extend(get_all_alerts())
    incident_store.extend(get_all_incidents())
    ml_finding_store.extend(get_all_ml_findings())
    investigation_store.extend(get_all_investigations())


def persist_event(event: dict) -> None:
    if STORAGE_BACKEND == "mongodb":
        from src.database.repository import save_event

        save_event(event)


def persist_alert(alert: dict) -> None:
    if STORAGE_BACKEND == "mongodb":
        from src.database.repository import save_alert

        save_alert(alert)


def persist_incidents(incidents: list[dict]) -> None:
    if STORAGE_BACKEND == "mongodb":
        from src.database.repository import save_incidents

        save_incidents(incidents)


def persist_ml_finding(finding: dict) -> None:
    if STORAGE_BACKEND == "mongodb":
        from src.database.repository import save_ml_finding

        save_ml_finding(finding)


def persist_investigation(investigation: dict) -> None:
    if STORAGE_BACKEND == "mongodb":
        from src.database.repository import save_investigation

        save_investigation(investigation)


def run_ml_analysis() -> list[dict]:
    findings = detect_anomalies(event_store)
    new_findings = []

    for finding in findings:
        is_duplicate = any(
            existing.get("event_id") == finding.get("event_id")
            for existing in ml_finding_store
        )

        if not is_duplicate:
            persist_ml_finding(finding)
            ml_finding_store.append(finding)
            new_findings.append(finding)

    return new_findings


def store_alert(
    alert: dict,
    generated_alerts: list[dict],
) -> None:
    """Store an alert and generate its investigation."""

    mapped_alert = map_alert_to_mitre(alert)
    investigation = generate_investigation(mapped_alert)

    persist_alert(mapped_alert)
    persist_investigation(investigation)

    alert_store.append(mapped_alert)
    investigation_store.append(investigation)
    generated_alerts.append(mapped_alert)

    # Recalculate incidents whenever a new alert is stored.
    incident_store[:] = correlate_alerts(alert_store)
    persist_incidents(incident_store)


class SecurityEvent(BaseModel):
    model_config = ConfigDict(extra="allow")

    event_id: str
    timestamp: datetime
    source: str
    event_type: str
    username: str | None = None
    hostname: str | None = None
    source_ip: str
    severity: str
    message: str
    additional_data: dict[str, Any] = Field(default_factory=dict)


@app.get("/")
def health_check():
    return {
        "status": "running",
        "service": "SOC Alert Ingestion API",
        "storage_backend": STORAGE_BACKEND,
    }


@app.post("/api/v1/events", status_code=201)
def receive_event(event: SecurityEvent):
    event_data = event.model_dump(mode="json")

    try:
        normalized_event = normalize_event(event_data)

    except (ValueError, AttributeError) as error:
        raise HTTPException(
            status_code=422,
            detail=str(error),
        ) from error

    # Prevent duplicate event IDs in MongoDB.
    if STORAGE_BACKEND == "mongodb" and any(
        existing["event_id"] == normalized_event["event_id"]
        for existing in event_store
    ):
        raise HTTPException(
            status_code=409,
            detail="An event with this event_id already exists",
        )

    persist_event(normalized_event)
    event_store.append(normalized_event)
    generated_alerts = []

    # Brute-force and suspicious-login detection
    if normalized_event["event_type"] == "successful_login":

        detected_alerts = detect_brute_force(event_store)

        for alert in detected_alerts:
            is_duplicate = any(
                existing["alert_type"] == alert["alert_type"]
                and existing["username"] == alert["username"]
                and existing["source_ip"] == alert["source_ip"]
                and existing["first_seen"] == alert["first_seen"]
                and existing["last_seen"] == alert["last_seen"]
                for existing in alert_store
            )

            if not is_duplicate:
                store_alert(alert, generated_alerts)

        # Suspicious-login detection
        suspicious_alerts = detect_suspicious_login(event_store)

        for alert in suspicious_alerts:
            is_duplicate = any(
                existing["alert_type"] == "suspicious_login"
                and existing["event_id"] == alert["event_id"]
                for existing in alert_store
            )

            if not is_duplicate:
                store_alert(alert, generated_alerts)

    # Password-spraying detection
    elif normalized_event["event_type"] == "failed_login":

        detected_alerts = detect_password_spray(event_store)

        for alert in detected_alerts:
            is_duplicate = any(
                existing["alert_type"] == alert["alert_type"]
                and existing["source_ip"] == alert["source_ip"]
                and existing["first_seen"] == alert["first_seen"]
                and existing["last_seen"] == alert["last_seen"]
                and existing["targeted_accounts"] == alert["targeted_accounts"]
                for existing in alert_store
            )

            if not is_duplicate:
                store_alert(alert, generated_alerts)

    # Malware detection
    elif normalized_event["event_type"] == "malware_detected":

        malware_alerts = detect_malware(event_store)

        for alert in malware_alerts:
            is_duplicate = any(
                existing["alert_type"] == "malware_detection"
                and existing["event_id"] == alert["event_id"]
                for existing in alert_store
            )

            if not is_duplicate:
                store_alert(alert, generated_alerts)

    # Network anomaly detection
    elif normalized_event["event_type"] == "network_connection":

        network_alerts = detect_network_anomalies(event_store)

        for alert in network_alerts:
            is_duplicate = any(
                existing["alert_type"] == "network_anomaly"
                and existing["event_id"] == alert["event_id"]
                for existing in alert_store
            )

            if not is_duplicate:
                store_alert(alert, generated_alerts)

    # Process anomaly detection
    elif normalized_event["event_type"] == "process_execution":

        process_alerts = detect_process_anomalies(event_store)

        for alert in process_alerts:
            is_duplicate = any(
                existing["alert_type"] == "process_anomaly"
                and existing["event_id"] == alert["event_id"]
                for existing in alert_store
            )

            if not is_duplicate:
                store_alert(alert, generated_alerts)

    return {
        "message": "Security event received and normalized",
        "event_id": normalized_event["event_id"],
        "total_events": len(event_store),
        "generated_alerts": generated_alerts,
        "total_alerts": len(alert_store),
    }


@app.get("/api/v1/events")
def get_events():
    return {
        "total_events": len(event_store),
        "events": event_store,
    }


@app.get("/api/v1/events/{event_id}")
def get_event(event_id: str):
    for event in event_store:
        if event["event_id"] == event_id:
            return event

    raise HTTPException(
        status_code=404,
        detail="Event not found",
    )


@app.get("/api/v1/alerts")
def get_alerts():
    return {
        "total_alerts": len(alert_store),
        "alerts": alert_store,
    }


@app.get("/api/v1/incidents")
def get_incidents():
    return {
        "total_incidents": len(incident_store),
        "incidents": incident_store,
    }


@app.get("/api/v1/ml-findings")
def get_ml_findings():
    return {
        "total_ml_findings": len(ml_finding_store),
        "ml_findings": ml_finding_store,
    }


@app.get("/api/v1/investigations")
def get_investigations():
    return {
        "total_investigations": len(investigation_store),
        "investigations": investigation_store,
    }


@app.post("/api/v1/investigations/{alert_id}/ai")
async def trigger_ai_investigation(alert_id: str):
    """Generate AI-assisted analysis for an existing SOC alert."""

    alert = next(
        (
            item
            for item in alert_store
            if item.get("alert_id") == alert_id
        ),
        None,
    )

    if alert is None:
        raise HTTPException(
            status_code=404,
            detail="Alert not found",
        )

    investigation_index = next(
        (
            index
            for index, item in enumerate(investigation_store)
            if item.get("alert_id") == alert_id
        ),
        None,
    )

    if investigation_index is None:
        # Create the initial rule-based investigation.
        rule_based_investigation = generate_investigation(alert)

        # Persist it and add it to the in-memory store.
        persist_investigation(rule_based_investigation)
        investigation_store.append(rule_based_investigation)

        investigation_index = len(investigation_store) - 1

    existing_investigation = investigation_store[investigation_index]

    # Generate AI analysis using the alert and rule-based evidence.
    ai_investigation = await generate_ai_investigation(
        alert,
        existing_investigation,
    )

    # Update the in-memory investigation.
    investigation_store[investigation_index] = ai_investigation

    # Update the same investigation in MongoDB.
    if STORAGE_BACKEND == "mongodb":
        from src.database.repository import update_investigation

        updated = update_investigation(ai_investigation)

        if not updated:
            raise HTTPException(
                status_code=500,
                detail="Failed to update investigation in MongoDB",
            )

    return {
        "message": "AI investigation completed",
        "investigation": ai_investigation,
    }


@app.post("/api/v1/ml-analysis")
def trigger_ml_analysis():
    if len(event_store) < 5:
        raise HTTPException(
            status_code=400,
            detail="At least 5 events are required for ML analysis",
        )

    findings = run_ml_analysis()

    return {
        "message": "ML anomaly analysis completed",
        "analyzed_events": len(event_store),
        "new_findings": len(findings),
        "total_ml_findings": len(ml_finding_store),
        "findings": findings,
    }
