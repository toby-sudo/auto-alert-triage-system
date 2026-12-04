
import logging
from pathlib import Path
from typing import Any

import chromadb
import httpx

logger = logging.getLogger(__name__)

OLLAMA_BASE_URL = "http://localhost:11434"
EMBEDDING_MODEL = "nomic-embed-text"
COLLECTION_NAME = "soc_security_knowledge"

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CHROMA_PATH = PROJECT_ROOT / "data" / "chroma"

SECURITY_KNOWLEDGE = [
    {
        "id": "brute-force",
        "category": "credential_access",
        "source": "SOC Security Knowledge Base",
        "content": (
            "Brute-force attacks involve repeated attempts to guess "
            "a user's password. SOC analysts should examine failed "
            "authentication counts, usernames, source IP addresses, "
            "time windows, and any successful login following failures. "
            "A successful login after repeated failures increases "
            "concern but does not independently prove account compromise. "
            "Review MFA activity, session activity, and authentication logs."
        ),
    },
    {
        "id": "password-spraying",
        "category": "credential_access",
        "source": "SOC Security Knowledge Base",
        "content": (
            "Password spraying involves trying a small number of "
            "commonly used passwords against multiple user accounts. "
            "Analysts should look for authentication failures across "
            "multiple usernames from the same source IP or related "
            "infrastructure. Review account patterns, time windows, "
            "successful authentications, and MFA events. MITRE ATT&CK "
            "technique T1110.003 describes password spraying."
        ),
    },
    {
        "id": "suspicious-login",
        "category": "authentication",
        "source": "SOC Security Knowledge Base",
        "content": (
            "A login from a new or unusual source IP can indicate "
            "suspicious authentication activity. A new IP alone is "
            "not proof of malicious activity. Analysts should compare "
            "the event with historical login patterns, device details, "
            "geographic context when available, MFA results, and "
            "subsequent account activity."
        ),
    },
    {
        "id": "malware-detection",
        "category": "endpoint_security",
        "source": "SOC Security Knowledge Base",
        "content": (
            "When an endpoint security tool reports malware detection, "
            "analysts should review the detection name, affected host, "
            "file path, process information, detection time, and "
            "security product response. Check whether the file was "
            "quarantined or blocked. Correlate endpoint telemetry "
            "with process execution and network activity."
        ),
    },
    {
        "id": "incident-response",
        "category": "incident_response",
        "source": "SOC Security Knowledge Base",
        "content": (
            "A SOC investigation should preserve relevant evidence, "
            "establish a timeline, identify affected accounts and "
            "hosts, assess scope, and document findings. Recommended "
            "containment actions must be validated by an authorized "
            "analyst. Record evidence gaps and distinguish confirmed "
            "observations from hypotheses."
        ),
    },
    {
        "id": "mitre-brute-force",
        "category": "mitre_attack",
        "source": "MITRE ATT&CK Reference",
        "content": (
            "MITRE ATT&CK technique T1110 is Brute Force under the "
            "Credential Access tactic. T1110.003 is Password Spraying. "
            "Technique mapping describes the behavior associated with "
            "an alert; it does not prove that an adversary successfully "
            "compromised an account."
        ),
    },
    {
        "id": "evidence-validation",
        "category": "investigation",
        "source": "SOC Security Knowledge Base",
        "content": (
            "Security investigation conclusions should be based on "
            "available telemetry. Validate timestamps, account names, "
            "hostnames, source IP addresses, event counts, and event "
            "sequences against original logs. Do not invent missing "
            "events or treat an alert classification as proof of "
            "successful exploitation."
        ),
    },
]


def _get_embedding(text: str) -> list[float]:
    """Generate a text embedding using the local Ollama model."""

    if not text.strip():
        raise ValueError("Embedding input cannot be empty.")

    try:
        with httpx.Client(timeout=60.0) as client:
            response = client.post(
                f"{OLLAMA_BASE_URL}/api/embeddings",
                json={
                    "model": EMBEDDING_MODEL,
                    "prompt": text,
                },
            )
            response.raise_for_status()
            result = response.json()

    except httpx.HTTPError as exc:
        raise RuntimeError(
            f"Ollama embedding request failed: {exc}"
        ) from exc

    embedding = result.get("embedding")

    if (
        not isinstance(embedding, list)
        or not embedding
        or not all(
            isinstance(value, (int, float))
            for value in embedding
        )
    ):
        raise RuntimeError("Ollama returned an invalid embedding.")

    return embedding


def _get_collection() -> Any:
    """Open the persistent ChromaDB collection."""

    CHROMA_PATH.mkdir(parents=True, exist_ok=True)

    client = chromadb.PersistentClient(
        path=str(CHROMA_PATH)
    )

    return client.get_or_create_collection(
        name=COLLECTION_NAME,
        metadata={"hnsw:space": "cosine"},
    )


def initialize_knowledge_base() -> int:
    """Insert the reference documents if the collection is empty."""

    collection = _get_collection()

    if collection.count() > 0:
        logger.info(
            "Knowledge base already contains %s documents.",
            collection.count(),
        )
        return collection.count()

    for document in SECURITY_KNOWLEDGE:
        embedding = _get_embedding(document["content"])

        collection.add(
            ids=[document["id"]],
            documents=[document["content"]],
            embeddings=[embedding],
            metadatas=[
                {
                    "category": document["category"],
                    "source": document["source"],
                }
            ],
        )

    logger.info(
        "Initialized knowledge base with %s documents.",
        collection.count(),
    )

    return collection.count()


def retrieve_relevant_knowledge(
    query: str,
    n_results: int = 3,
) -> list[dict[str, Any]]:
    """Retrieve relevant cybersecurity knowledge using vector similarity."""

    if not query.strip():
        raise ValueError("Knowledge retrieval query cannot be empty.")

    if n_results < 1:
        raise ValueError("n_results must be at least 1.")

    initialize_knowledge_base()

    collection = _get_collection()
    query_embedding = _get_embedding(query)

    result = collection.query(
        query_embeddings=[query_embedding],
        n_results=min(n_results, collection.count()),
        include=["documents", "metadatas", "distances"],
    )

    documents = result.get("documents", [[]])[0]
    metadatas = result.get("metadatas", [[]])[0]
    distances = result.get("distances", [[]])[0]

    retrieved = []

    for document, metadata, distance in zip(
        documents,
        metadatas,
        distances,
    ):
        retrieved.append(
            {
                "content": document,
                "source": metadata.get("source", "Unknown"),
                "category": metadata.get("category", "Unknown"),
                "distance": distance,
            }
        )

    return retrieved
