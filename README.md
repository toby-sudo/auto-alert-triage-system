# AI-Powered SOC Alert Triage System

An AI-assisted Security Operations Center (SOC) platform built with Python. The system ingests security events, detects suspicious activity, correlates alerts, identifies anomalies, maps detections to MITRE ATT&CK, and generates AI-assisted security investigations.

The project uses MongoDB Atlas for persistent storage and a locally running Ollama model for AI-assisted investigation.

## Implemented Features

### 1. Security Event Ingestion and Normalization
- REST API built with FastAPI.
- Security event normalization.
- UTC timestamp standardization.
- Event storage in MongoDB Atlas.

### 2. Rule-Based Threat Detection
- Brute-force detection.
- Password-spray detection.
- Suspicious login detection.
- Malware detection.
- Network and process anomaly detection.

### 3. Alert Correlation
- Correlates related security alerts using shared attributes.
- Uses a time window to identify related activity.

### 4. Machine Learning Anomaly Detection
- Uses Scikit-learn Isolation Forest.
- Analyzes historical event features.
- Identifies potentially anomalous activity.

### 5. MITRE ATT&CK Mapping
- Maps detected activity to relevant MITRE ATT&CK techniques.
- Includes technique identifiers, names, and tactics.

### 6. Rule-Based Security Investigation
- Generates investigation summaries.
- Includes available alert evidence.
- Provides recommended investigation actions.
- Identifies investigation limitations.

### 7. AI-Assisted Investigation
- Integrates a locally running Ollama model.
- Uses Qwen 2.5 1.5B for investigation enrichment.
- Analyzes alerts alongside rule-based investigation results.
- Produces structured JSON analysis.
- Includes observations, assessments, recommended actions, and confidence.
- Falls back to rule-based investigation if AI processing fails.
- Requires analyst review of AI-generated assessments.

### 8. Database Persistence
- MongoDB Atlas integration.
- Stores events, alerts, incidents, ML findings, and investigations.
- Supports retrieving persisted investigation results.

## Technology Stack

| Category | Technology |
|---|---|
| Programming Language | Python 3.12 |
| API Framework | FastAPI |
| Database | MongoDB Atlas |
| Database Driver | PyMongo |
| Data Processing | Pandas |
| Machine Learning | Scikit-learn |
| Local AI Runtime | Ollama |
| AI Model | Qwen 2.5 1.5B |
| HTTP Client | HTTPX |
| Testing | Pytest |
| Code Quality | Ruff |
| API Documentation | Swagger UI |

## Project Architecture

Security Events → FastAPI Ingestion API → Event Normalization → Rule-Based Detection → Alert Correlation

Detected alerts are enriched through MITRE ATT&CK mapping and machine learning anomaly analysis.

Rule-Based Investigation → Ollama AI Investigation → Analyst Review

MongoDB Atlas provides persistent storage for project data.

## Running the Project

### 1. Activate the virtual environment

```bash
cd ~/auto-alert-triage-system
source venv/bin/activate
```

### 2. Verify Ollama

```bash
ollama list
```

The configured model is `qwen2.5:1.5b`.

### 3. Start the FastAPI application

```bash
SOC_STORAGE_BACKEND=mongodb python -m uvicorn src.ingestion.api:app --reload
```

### 4. Open API documentation

Swagger UI: http://127.0.0.1:8000/docs

Application health endpoint: http://127.0.0.1:8000/

## AI Investigation Endpoint

```http
POST /api/v1/investigations/{alert_id}/ai
```

The endpoint:
1. Retrieves the alert and its existing rule-based investigation.
2. Sends the supplied evidence to the local Ollama model.
3. Validates the returned JSON structure.
4. Adds AI analysis to the investigation.
5. Persists the updated investigation in MongoDB Atlas.

If AI processing fails, the system retains the rule-based investigation.

## Running Tests

Run the complete test suite:

```bash
python -m pytest -q
```

Run code quality checks:

```bash
ruff check .
```

## Project Status

Implemented:
- Event ingestion and normalization.
- Rule-based threat detection.
- Alert correlation.
- Machine learning anomaly detection.
- MITRE ATT&CK mapping.
- Rule-based investigations.
- Local AI-assisted investigations.
- MongoDB Atlas persistence.
- Automated test coverage.

Planned enhancements:
- SOC dashboard and visualization.
- RAG-based investigation knowledge retrieval.
- Additional integrations and detection capabilities.

## Important Notes

- The project currently uses simulated security events for testing.
- AI-generated analysis is advisory, not proof of a security incident.
- Detection results and AI recommendations require analyst validation.
- The current AI integration uses a local Ollama model.
- ChromaDB, RAG, cloud LLM APIs, and a Streamlit dashboard are not currently implemented.