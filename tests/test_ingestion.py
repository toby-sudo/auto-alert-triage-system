from src.ingestion.file_loader import load_alerts


def test_load_json_alerts():
    alerts = load_alerts("data/raw/sample_alerts.json")

    assert len(alerts) == 3
    assert alerts[0]["alert_id"] == "ALT-001"
    assert alerts[1]["severity"] == "critical"


def test_load_csv_alerts():
    alerts = load_alerts("data/raw/sample_alerts.csv")

    assert len(alerts) == 3
    assert alerts[0]["alert_id"] == "ALT-004"
    assert alerts[1]["severity"] == "critical"