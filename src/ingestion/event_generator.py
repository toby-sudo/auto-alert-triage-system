import json
import random
import time
import uuid
from datetime import UTC, datetime

import requests

# Simulated users and machines
USERS = [
    "admin@example.com",
    "analyst@example.com",
    "employee@example.com",
    "developer@example.com",
]

HOSTNAMES = [
    "WORKSTATION-01",
    "WORKSTATION-02",
    "SERVER-01",
    "LAPTOP-05",
]

# Documentation-only IP ranges; no real attacker infrastructure.
EXTERNAL_IPS = [
    "198.51.100.10",
    "198.51.100.25",
    "203.0.113.15",
    "203.0.113.40",
]

INTERNAL_IPS = [
    "10.0.0.10",
    "10.0.0.25",
    "192.168.1.15",
    "192.168.1.30",
]


def generate_event() -> dict:
    """
    Generate one simulated security event.
    """

    event_type = random.choices(
        population=[
            "failed_login",
            "successful_login",
            "process_execution",
            "malware_detected",
            "network_connection",
        ],
        weights=[35, 30, 15, 10, 10],
        k=1,
    )[0]

    username = random.choice(USERS)
    hostname = random.choice(HOSTNAMES)

    event = {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(UTC).isoformat(
            timespec="seconds"
        ).replace("+00:00", "Z"),
        "source": "SOC Event Simulator",
        "event_type": event_type,
        "username": username,
        "hostname": hostname,
        "source_ip": random.choice(EXTERNAL_IPS),
        "severity": "low",
        "message": "",
    }

    if event_type == "failed_login":
        event["severity"] = "medium"
        event["message"] = (
            f"Failed login attempt for {username}"
        )

    elif event_type == "successful_login":
        event["severity"] = "low"
        event["message"] = (
            f"Successful login for {username}"
        )

    elif event_type == "process_execution":
        event["severity"] = "medium"
        event["process_name"] = random.choice([
            "powershell.exe",
            "cmd.exe",
            "python.exe",
            "chrome.exe",
        ])
        event["message"] = (
            f"Process execution detected on {hostname}"
        )

    elif event_type == "malware_detected":
        event["severity"] = "critical"
        event["process_name"] = random.choice([
            "suspicious.exe",
            "payload.exe",
            "unknown_script.ps1",
        ])
        event["message"] = (
            f"Potential malware detected on {hostname}"
        )

    elif event_type == "network_connection":
        event["severity"] = "medium"
        event["destination_ip"] = random.choice(EXTERNAL_IPS)
        event["source_ip"] = random.choice(INTERNAL_IPS)
        event["destination_port"] = random.choice([
            80, 443, 8080, 4444, 3389
        ])
        event["message"] = (
            f"Network connection from {hostname}"
        )

    return event

def run_event_stream(interval_seconds: float = 2.0):
    """
    Generate events continuously until the user stops execution.
    """

    print("Starting SOC event simulator...")
    print("Press Ctrl+C to stop.\n")

    try:
        while True:
            event = generate_event()

            print(
                json.dumps(event, indent=2),
                flush=True
            )

            time.sleep(interval_seconds)

    except KeyboardInterrupt:
        print("\nSOC event simulator stopped.")

def send_event_to_api(
    event: dict,
    api_url: str = "http://127.0.0.1:8000/api/v1/events",
) -> None:
    try:
        response = requests.post(
            api_url,
            json=event,
            timeout=5,
        )

        response.raise_for_status()

        print(
            f"Event sent successfully: "
            f"{event['event_id']} | "
            f"Status: {response.status_code}"
        )

    except requests.exceptions.RequestException as error:
        print(f"Failed to send event: {error}")
    


def run_api_event_stream(interval_seconds: float = 2.0) -> None:
    print("Starting API event stream...")
    print("Press Ctrl+C to stop.")

    try:
        while True:
            event = generate_event()

            print(f"\nGenerated: {event['event_type']}")

            send_event_to_api(event)

            time.sleep(interval_seconds)

    except KeyboardInterrupt:
        print("\nEvent stream stopped.")


def generate_brute_force_scenario() -> list[dict]:
    """
    Generate a linked brute-force attack sequence.
    Five failed logins followed by one successful login.
    """

    username = "admin@example.com"
    source_ip = "198.51.100.10"
    hostname = "SERVER-01"

    events = []

    # Generate five failed login attempts.
    for attempt in range(1, 6):
        event = {
            "event_id": str(uuid.uuid4()),
            "timestamp": datetime.now(UTC).isoformat(
                timespec="seconds"
            ).replace("+00:00", "Z"),
            "source": "SOC Event Simulator",
            "event_type": "failed_login",
            "username": username,
            "hostname": hostname,
            "source_ip": source_ip,
            "severity": "medium",
            "attempt_number": attempt,
            "scenario": "brute_force",
            "message": f"Failed login attempt {attempt} for {username}",
        }

        events.append(event)

    # Generate a successful login using the same IP and account.
    success_event = {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(UTC).isoformat(
            timespec="seconds"
        ).replace("+00:00", "Z"),
        "source": "SOC Event Simulator",
        "event_type": "successful_login",
        "username": username,
        "hostname": hostname,
        "source_ip": source_ip,
        "severity": "high",
        "scenario": "brute_force",
        "message": f"Successful login after repeated failures for {username}",
    }

    events.append(success_event)

    return events

if __name__ == "__main__":
    run_api_event_stream() 
