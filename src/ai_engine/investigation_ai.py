
import json
import logging
from datetime import UTC, datetime
from typing import Any

from src.ai_engine.ollama_client import ollama_client
from src.ai_engine.rag import retrieve_relevant_knowledge

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """
You are an experienced cybersecurity SOC investigation assistant.

Analyze the supplied security alert and rule-based investigation.

Core requirements:
1. Use only the supplied alert and investigation as evidence.
2. Never invent users, IP addresses, timestamps, events or evidence.
3. Never claim that an attack or account compromise is confirmed.
4. Distinguish observed facts from possible explanations.
5. Use the rule-based investigation as the authoritative source
   for detected activity.
6. Use retrieved security knowledge only as reference material
   for interpreting behavior and recommending investigation steps.
7. Never present retrieved reference material as proof that an
   event occurred in this investigation.
8. Recommend practical investigation steps for a SOC analyst.
9. Explicitly mention evidence gaps and investigation limitations.
10. Do not recommend destructive actions without analyst validation.
11. Return only valid JSON without Markdown code fences.

Brute-force investigation requirements:
When the alert type is brute_force:
1. Identify the number of failed login attempts from the evidence.
2. Identify the username and source IP.
3. Explicitly explain that the detection pattern includes
   repeated failed login attempts followed by a successful login
   when this is stated in the supplied alert or assessment.
4. Explain why a successful login following repeated failures
   increases the risk of possible account compromise.
5. Do not omit the successful login from the assessment
   when the supplied evidence establishes that it occurred.
6. Do not invent a successful-login timestamp if one is unavailable.
7. Recommend reviewing authentication logs, MFA activity,
   source IP reputation and session activity.

For other alert types:
Analyze the supplied evidence according to the alert type.
Do not apply brute-force assumptions to unrelated alerts.

Use exactly this JSON structure:
{
  "summary": "Short investigation summary",
  "assessment": "Evidence-based assessment",
  "key_observations": ["Observation 1"],
  "recommended_actions": ["Action 1"],
  "limitations": ["Limitation 1"],
  "confidence": "low"
}

The confidence field must be one of:
low, medium, high.

Confidence refers to confidence in the observed detection pattern,
not proof that an attack succeeded.
"""


def _validate_ai_result(
    result: Any,
) -> dict[str, Any]:
    """Validate the structure returned by the AI model."""

    if not isinstance(result, dict):
        raise TypeError("AI response must be a JSON object.")

    required_fields = {
        "summary",
        "assessment",
        "key_observations",
        "recommended_actions",
        "limitations",
        "confidence",
    }

    if not required_fields.issubset(result):
        raise ValueError("AI response is missing required fields.")

    text_fields = ["summary", "assessment"]

    for field in text_fields:
        if not isinstance(result[field], str) or not result[field].strip():
            raise ValueError(f"Invalid AI response field: {field}")

    list_fields = [
        "key_observations",
        "recommended_actions",
        "limitations",
    ]

    for field in list_fields:
        if not isinstance(result[field], list):
            raise TypeError(f"AI response field must be a list: {field}")

        if not all(
            isinstance(item, str) and item.strip()
            for item in result[field]
        ):
            raise ValueError(f"Invalid items in AI response field: {field}")

    if result["confidence"] not in {"low", "medium", "high"}:
        raise ValueError("Invalid AI confidence value.")

    return result


async def generate_ai_investigation(
    alert: dict[str, Any],
    rule_based_investigation: dict[str, Any],
) -> dict[str, Any]:
    """
    Enrich a rule-based investigation using RAG and local Ollama AI.

    Alert evidence remains authoritative. Retrieved knowledge is
    reference material and requires analyst review.
    """

    if not isinstance(alert, dict):
        raise TypeError("Alert must be a dictionary.")

    if not isinstance(rule_based_investigation, dict):
        raise TypeError(
            "Rule-based investigation must be a dictionary."
        )

    rag_results: list[dict[str, Any]] = []
    rag_status = "unavailable"

    retrieval_query = (
        f"Alert type: {alert.get('alert_type', '')}\n"
        f"Alert description: {alert.get('description', '')}\n"
        f"Rule-based assessment: "
        f"{rule_based_investigation.get('assessment', '')}\n"
        f"Alert evidence: {json.dumps(alert, default=str)}"
    )

    try:
        rag_results = retrieve_relevant_knowledge(
            retrieval_query,
            n_results=3,
        )
        rag_status = "retrieved" if rag_results else "empty"

    except (RuntimeError, ValueError, OSError) as exc:
        logger.warning(
            "RAG retrieval unavailable; continuing without knowledge "
            "retrieval: %s",
            exc,
        )

    rag_context = [
        {
            "source": item["source"],
            "category": item["category"],
            "content": item["content"],
        }
        for item in rag_results
    ]

    prompt_data = {
        "alert": alert,
        "rule_based_investigation": rule_based_investigation,
        "retrieved_reference_knowledge": rag_context,
    }

    prompt = (
        "Investigate the following SOC alert using the supplied data.\n"
        "The alert and rule-based investigation are the authoritative "
        "sources of observed evidence.\n"
        "Retrieved reference knowledge is background guidance only. "
        "Do not describe reference material as an observed event or "
        "as proof of compromise.\n"
        "For brute-force alerts, explicitly explain whether the supplied "
        "detection describes failed login attempts followed by a successful "
        "login. Include that sequence in the assessment and summary when "
        "supported by the supplied data. Do not infer missing events.\n\n"
        f"{json.dumps(prompt_data, indent=2, default=str)}"
    )

    try:
        response = await ollama_client.generate(
            prompt=prompt,
            system_prompt=SYSTEM_PROMPT,
            json_mode=True,
        )

        ai_result = json.loads(response["response"])
        validated_result = _validate_ai_result(ai_result)

        return {
            **rule_based_investigation,
            "ai_analysis": validated_result,
            "ai_status": "completed",
            "ai_model": response["model"],
            "ai_generated_at": datetime.now(UTC).isoformat(),
            "generated_by": "ollama_ai_investigation_engine",
            "rag_status": rag_status,
            "rag_context": rag_context,
            "analyst_review_required": True,
        }

    except (
        RuntimeError,
        ValueError,
        TypeError,
        json.JSONDecodeError,
    ) as exc:
        logger.warning(
            "AI investigation failed; retaining rule-based result: %s",
            exc,
        )

        return {
            **rule_based_investigation,
            "ai_analysis": None,
            "ai_status": "fallback",
            "ai_error": str(exc),
            "generated_by": "rule_based_investigation_engine",
            "rag_status": rag_status,
            "rag_context": rag_context,
            "analyst_review_required": True,
        }
