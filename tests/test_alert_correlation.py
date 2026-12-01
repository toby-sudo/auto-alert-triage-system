from src.correlation.alert_correlation import correlate_alerts


def test_correlate_alerts_with_same_username():
    alerts = [
        {
            "alert_type": "brute_force",
            "username": "admin@example.com",
            "first_seen": "2026-11-25T10:00:00+00:00",
        },
        {
            "alert_type": "suspicious_login",
            "username": "admin@example.com",
            "first_seen": "2026-11-25T10:05:00+00:00",
        },
    ]

    incidents = correlate_alerts(alerts)

    assert len(incidents) == 1
    assert incidents[0]["alert_count"] == 2


def test_alerts_outside_time_window_are_not_correlated():
    alerts = [
        {
            "alert_type": "brute_force",
            "username": "admin@example.com",
            "first_seen": "2026-11-25T10:00:00+00:00",
        },
        {
            "alert_type": "malware_detection",
            "username": "admin@example.com",
            "first_seen": "2026-11-25T10:20:00+00:00",
        },
    ]

    incidents = correlate_alerts(alerts)

    assert incidents == []


def test_alerts_with_same_source_ip_are_correlated():
    alerts = [
        {
            "alert_type": "password_spray",
            "source_ip": "192.0.2.10",
            "first_seen": "2026-11-25T10:00:00+00:00",
        },
        {
            "alert_type": "network_anomaly",
            "source_ip": "192.0.2.10",
            "first_seen": "2026-11-25T10:08:00+00:00",
        },
    ]

    incidents = correlate_alerts(alerts)

    assert len(incidents) == 1
    assert incidents[0]["alert_count"] == 2


def test_alerts_without_timestamps_are_not_correlated():
    alerts = [
        {
            "alert_type": "malware_detection",
            "username": "admin@example.com",
        },
        {
            "alert_type": "process_anomaly",
            "username": "admin@example.com",
        },
    ]

    incidents = correlate_alerts(alerts)

    assert incidents == []


def test_alerts_without_shared_entities_are_not_correlated():
    alerts = [
        {
            "alert_type": "brute_force",
            "username": "admin@example.com",
            "first_seen": "2026-11-25T10:00:00+00:00",
        },
        {
            "alert_type": "malware_detection",
            "username": "user@example.com",
            "first_seen": "2026-11-25T10:05:00+00:00",
        },
    ]

    incidents = correlate_alerts(alerts)

    assert incidents == []

def test_correlate_alerts_with_chained_entities():
    alerts = [
        {
            "alert_type": "brute_force",
            "username": "admin@example.com",
            "source_ip": "192.0.2.10",
            "first_seen": "2026-11-25T10:00:00+00:00",
        },
        {
            "alert_type": "network_anomaly",
            "username": "admin@example.com",
            "hostname": "server-01",
            "first_seen": "2026-11-25T10:05:00+00:00",
        },
        {
            "alert_type": "malware_detection",
            "hostname": "server-01",
            "first_seen": "2026-11-25T10:08:00+00:00",
        },
    ]

    incidents = correlate_alerts(alerts)

    assert len(incidents) == 1
    assert incidents[0]["alert_count"] == 3