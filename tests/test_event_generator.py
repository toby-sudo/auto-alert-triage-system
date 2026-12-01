
from src.ingestion.event_generator import (
    generate_brute_force_scenario,
)


def test_brute_force_scenario():
    events = generate_brute_force_scenario()

    assert len(events) == 6

    failed_events = [
        event for event in events
        if event["event_type"] == "failed_login"
    ]

    successful_events = [
        event for event in events
        if event["event_type"] == "successful_login"
    ]

    assert len(failed_events) == 5
    assert len(successful_events) == 1

    # All events must belong to the same account and IP.
    assert len({event["username"] for event in events}) == 1
    assert len({event["source_ip"] for event in events}) == 1

    # Every event must have a unique ID.
    assert len({event["event_id"] for event in events}) == 6
