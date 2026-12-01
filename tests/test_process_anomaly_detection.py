
from src.detection.process_anomaly_detection import (
    detect_process_anomalies,
)


def create_process_event(
    command_line: str,
) -> dict:
    return {
        "event_id": "PROC-001",
        "event_type": "process_execution",
        "username": "analyst@example.com",
        "hostname": "workstation-01",
        "source_ip": "192.0.2.50",
        "command_line": command_line,
        "timestamp": "2026-11-25T10:00:00Z",
    }


def test_detect_encoded_powershell_command():
    events = [
        create_process_event(
            "powershell.exe -EncodedCommand ABC123"
        )
    ]

    alerts = detect_process_anomalies(events)

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "process_anomaly"
    assert alerts[0]["severity"] == "high"
    assert "-encodedcommand" in alerts[0]["matched_patterns"]


def test_detect_hidden_powershell_window():
    events = [
        create_process_event(
            "powershell.exe -WindowStyle Hidden"
        )
    ]

    alerts = detect_process_anomalies(events)

    assert len(alerts) == 1
    assert "-windowstyle hidden" in alerts[0]["matched_patterns"]


def test_detect_windows_script_host():
    events = [
        create_process_event(
            "wscript.exe suspicious.vbs"
        )
    ]

    alerts = detect_process_anomalies(events)

    assert len(alerts) == 1
    assert "wscript.exe" in alerts[0]["matched_patterns"]


def test_ignore_normal_process_execution():
    events = [
        create_process_event(
            "python app.py"
        )
    ]

    alerts = detect_process_anomalies(events)

    assert alerts == []


def test_ignore_non_process_events():
    event = create_process_event(
        "powershell.exe -EncodedCommand ABC123"
    )
    event["event_type"] = "successful_login"

    alerts = detect_process_anomalies([event])

    assert alerts == []


def test_ignore_non_string_command_line():
    event = create_process_event("")
    event["command_line"] = None

    alerts = detect_process_anomalies([event])

    assert alerts == []


def test_empty_event_list():
    alerts = detect_process_anomalies([])

    assert alerts == []
