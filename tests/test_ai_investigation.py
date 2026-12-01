
import asyncio
import json

import pytest

from src.ai_engine import investigation_ai


@pytest.fixture
def sample_alert():
    return {
        "alert_id": "AI-TEST-001",
        "alert_type": "brute_force",
        "severity": "high",
        "username": "test_user",
        "source_ip": "198.51.100.25",
        "event_count": 5,
        "failed_attempts": 5,
        "description": (
            "Five failed login attempts followed by a successful login."
        ),
    }


@pytest.fixture
def sample_rule_investigation(sample_alert):
    return {
        "investigation_id": "INV-001",
        "alert_id": sample_alert["alert_id"],
        "alert_type": "brute_force",
        "title": "Possible brute-force attack",
        "severity": "high",
        "assessment": "Repeated failed logins followed by success.",
        "evidence": [
            {"field": "username", "value": "test_user"},
            {"field": "source_ip", "value": "198.51.100.25"},
        ],
        "recommended_actions": [
            "Review authentication logs."
        ],
        "limitations": [
            "The pattern does not prove account compromise."
        ],
        "generated_by": "rule_based_investigation_engine",
    }


@pytest.fixture
def valid_ai_response():
    return {
        "summary": "Repeated failed logins followed by a successful login.",
        "assessment": "The pattern is consistent with possible brute force.",
        "key_observations": [
            "Five failed login attempts were observed."
        ],
        "recommended_actions": [
            "Review authentication logs."
        ],
        "limitations": [
            "Account compromise is not confirmed."
        ],
        "confidence": "medium",
    }


def test_ai_investigation_success(
    monkeypatch,
    sample_alert,
    sample_rule_investigation,
    valid_ai_response,
):
    async def mock_generate(**kwargs):
        return {
            "model": "qwen2.5:1.5b",
            "response": json.dumps(valid_ai_response),
            "done": True,
        }

    monkeypatch.setattr(
        investigation_ai.ollama_client,
        "generate",
        mock_generate,
    )

    result = asyncio.run(
        investigation_ai.generate_ai_investigation(
            sample_alert,
            sample_rule_investigation,
        )
    )

    assert result["ai_status"] == "completed"
    assert result["generated_by"] == "ollama_ai_investigation_engine"
    assert result["ai_model"] == "qwen2.5:1.5b"
    assert result["ai_analysis"]["confidence"] == "medium"
    assert result["analyst_review_required"] is True


def test_invalid_json_uses_rule_based_fallback(
    monkeypatch,
    sample_alert,
    sample_rule_investigation,
):
    async def mock_generate(**kwargs):
        return {
            "model": "qwen2.5:1.5b",
            "response": "This is not valid JSON",
            "done": True,
        }

    monkeypatch.setattr(
        investigation_ai.ollama_client,
        "generate",
        mock_generate,
    )

    result = asyncio.run(
        investigation_ai.generate_ai_investigation(
            sample_alert,
            sample_rule_investigation,
        )
    )

    assert result["ai_status"] == "fallback"
    assert result["ai_analysis"] is None
    assert result["generated_by"] == "rule_based_investigation_engine"
    assert result["recommended_actions"] == (
        sample_rule_investigation["recommended_actions"]
    )


def test_ollama_unavailable_uses_rule_based_fallback(
    monkeypatch,
    sample_alert,
    sample_rule_investigation,
):
    async def mock_generate(**kwargs):
        raise RuntimeError("Ollama is unavailable.")

    monkeypatch.setattr(
        investigation_ai.ollama_client,
        "generate",
        mock_generate,
    )

    result = asyncio.run(
        investigation_ai.generate_ai_investigation(
            sample_alert,
            sample_rule_investigation,
        )
    )

    assert result["ai_status"] == "fallback"
    assert result["ai_analysis"] is None
    assert result["generated_by"] == "rule_based_investigation_engine"
    assert "Ollama is unavailable" in result["ai_error"]


def test_invalid_ai_structure_uses_fallback(
    monkeypatch,
    sample_alert,
    sample_rule_investigation,
):
    async def mock_generate(**kwargs):
        return {
            "model": "qwen2.5:1.5b",
            "response": json.dumps({"summary": "Incomplete response"}),
            "done": True,
        }

    monkeypatch.setattr(
        investigation_ai.ollama_client,
        "generate",
        mock_generate,
    )

    result = asyncio.run(
        investigation_ai.generate_ai_investigation(
            sample_alert,
            sample_rule_investigation,
        )
    )

    assert result["ai_status"] == "fallback"
    assert result["ai_analysis"] is None
    assert result["generated_by"] == "rule_based_investigation_engine"


def test_invalid_alert_raises_type_error():
    with pytest.raises(TypeError):
        asyncio.run(
            investigation_ai.generate_ai_investigation(
                "invalid alert",
                {},
            )
        )


def test_invalid_rule_investigation_raises_type_error(sample_alert):
    with pytest.raises(TypeError):
        asyncio.run(
            investigation_ai.generate_ai_investigation(
                sample_alert,
                "invalid investigation",
            )
        )
