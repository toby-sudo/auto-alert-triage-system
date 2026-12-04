# AI-Powered SOC Alert Triage System

An AI-assisted Security Operations Center (SOC) alert triage system built with Python, FastAPI, MongoDB Atlas, Machine Learning, Streamlit, and locally hosted LLMs.

The project demonstrates security event ingestion, threat detection, alert correlation, anomaly detection, AI-assisted investigation, and Retrieval-Augmented Generation (RAG) to support security analysts.

## Features

### 1. Security Event Ingestion and Normalization
- REST API for receiving security events.
- Event normalization and UTC timestamp handling.
- Structured event storage.

### 2. Rule-Based Threat Detection
- Brute-force login detection.
- Password-spraying detection.
- Suspicious login detection based on source IP.
- Malware detection from security events.
- Network and process anomaly detection.

### 3. Alert Correlation
- Correlates related alerts using username, hostname, and source IP.
- Uses a configurable time window to identify related activity.
- Groups related security alerts for investigation.

### 4. Machine Learning Anomaly Detection
- Uses the Isolation Forest algorithm.
- Analyzes historical event features.
- Identifies potentially anomalous activity.
- Exposes ML findings through REST API endpoints.

### 5. MITRE ATT&CK Mapping
- Maps detected security activity to relevant MITRE ATT&CK techniques.
- Includes mappings for credential-access techniques such as T1110 and T1110.003.

### 6. AI-Assisted Security Investigation
- Generates investigation summaries using a locally hosted Ollama model.
- Combines alert context and rule-based investigation findings.
- Validates AI-generated output and provides a fallback when needed.
- Presents AI findings to support analyst investigation.

### 7. Retrieval-Augmented Generation (RAG)
- Uses ChromaDB as a local vector database.
- Generates embeddings using the Ollama `nomic-embed-text` model.
- Retrieves relevant documents from a locally curated SOC knowledge base.
- Adds retrieved context to AI-assisted investigations.

### 8. MongoDB Atlas Persistence
- Supports MongoDB Atlas for persistent storage.
- Stores events, alerts, incidents, ML findings, and investigations.
- Supports an in-memory storage backend for testing.

### 9. Streamlit SOC Dashboard
- Displays security events, alerts, incidents, and ML findings.
- Provides visual summaries and alert analysis.
- Supports triggering ML analysis.
- Supports AI-assisted alert investigation.
- Displays investigation results and RAG retrieval information.

## Technology Stack

| Category | Technologies |
|---|---|
| Programming Language | Python |
| Backend API | FastAPI |
| Dashboard | Streamlit, Plotly |
| Database | MongoDB Atlas |
| Machine Learning | Scikit-learn, Isolation Forest |
| AI / LLM | Ollama |
| Embeddings | nomic-embed-text |
| Vector Database | ChromaDB |
| Security Framework | MITRE ATT&CK |
| Testing | Pytest |
| Code Quality | Ruff |
| API Server | Uvicorn |

## Architecture

```text
Security Events
      |
      v
FastAPI Ingestion API
      |
      v
Event Normalization
      |
      v
Rule-Based Detection
      |
      v
Alert Correlation
      |
      +----------------------+
      |                      |
      v                      v
Machine Learning       MITRE ATT&CK
Anomaly Detection      Technique Mapping
      |                      |
      +----------+-----------+
                 |
                 v
          MongoDB Atlas
                 |
                 v
       AI-Assisted Investigation
                 |
          +------+------+
          |             |
          v             v
       Ollama       RAG Retrieval
                    ChromaDB
          |             |
          +------+------+
                 |
                 v
         Investigation Results
                 |
                 v
          Streamlit Dashboard
```

## Prerequisites


## Project Screenshots

### Dashboard Overview
![SOC Dashboard Overview](docs/images/dashboard-overview.webp)

### Machine Learning Anomaly Detection
![ML Anomaly Detection](docs/images/ml-anomaly-detection.webp)

### Brute Force Detection
![Brute Force Alert](docs/images/brute-force-alert.png)

### AI-Assisted Investigation
![AI Investigation Report - Part 1](docs/images/ai-investigation-report-1.png)

![AI Investigation Report - Part 2](docs/images/ai-investigation-report-2.png)

### RAG Knowledge Retrieval
![RAG Retrieval - Part 1](docs/images/rag-retrieval-1.png)

![RAG Retrieval - Part 2](docs/images/rag-retrieval-2.png)

- Python 3.12
- Git
- MongoDB Atlas account (optional when using in-memory storage)
- Ollama for local AI investigation and embeddings

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/toby-sudo/auto-alert-triage-system.git
cd auto-alert-triage-system
```

### 2. Create and activate a virtual environment

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure environment variables

Create your local environment file:

```bash
cp .env.example .env
```

Configure the following variables in `.env`:

```env
MONGODB_URI=your_mongodb_atlas_connection_string
MONGODB_DATABASE=SOC_alert_triage
SOC_STORAGE_BACKEND=mongodb
```

For in-memory storage during local testing, set:

```env
SOC_STORAGE_BACKEND=memory
```

Keep `.env` private. Do not commit database credentials or other secrets to GitHub.

### 5. Configure Ollama

Install and start Ollama, then download the required models:

```bash
ollama pull qwen2.5:1.5b
ollama pull nomic-embed-text
```

Verify the Ollama service:

```bash
ollama list
```

The application uses the local Ollama service at:

```text
http://localhost:11434
```

### 6. Start the FastAPI backend

```bash
uvicorn src.ingestion.api:app --reload
```

API base URL:

```text
http://127.0.0.1:8000
```

Interactive API documentation:

```text
http://127.0.0.1:8000/docs
```

### 7. Start the Streamlit dashboard

Open a second terminal, navigate to the project directory, activate the virtual environment, and run:

```bash
streamlit run dashboard/app.py
```

The dashboard connects to the FastAPI backend at:

```text
http://127.0.0.1:8000
```

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | API health information |
| POST | `/api/v1/events` | Ingest a security event |
| GET | `/api/v1/events` | Retrieve security events |
| GET | `/api/v1/events/{event_id}` | Retrieve an event by ID |
| GET | `/api/v1/alerts` | Retrieve detected alerts |
| GET | `/api/v1/incidents` | Retrieve correlated incidents |
| GET | `/api/v1/ml-findings` | Retrieve ML findings |
| POST | `/api/v1/ml-analysis` | Run ML anomaly analysis |
| GET | `/api/v1/investigations` | Retrieve investigations |
| POST | `/api/v1/investigations/{alert_id}/ai` | Run AI-assisted investigation |

## Running Tests

Run the complete test suite:

```bash
python -m pytest -q
```

Run code quality checks:

```bash
ruff check .
```

The project test suite has passed **106 tests**.

## Project Storage

The application supports two storage modes:

- **MongoDB Atlas:** Persistent storage for application data.
- **Memory:** In-memory storage, useful for local testing.

The ChromaDB vector store is maintained locally under:

```text
data/chroma/
```

This generated database directory is excluded from Git.

## Limitations and Security Notes

- The project uses synthetic security events for testing and demonstration.
- The SOC knowledge base contains locally curated documents; it is not a live threat-intelligence feed.
- AI-generated investigation results are advisory and require analyst verification.
- Local AI functionality depends on the Ollama service and the required models.
- This is a portfolio and learning project, not a production-ready SIEM or SOAR platform.
- Protect MongoDB credentials and never commit `.env` to the repository.

## Project Status

Implemented:
- Security event ingestion and normalization
- Rule-based threat detection
- Alert correlation
- Machine learning anomaly detection
- MITRE ATT&CK mapping
- MongoDB Atlas persistence
- AI-assisted investigation using Ollama
- RAG-based knowledge retrieval using ChromaDB
- Streamlit SOC dashboard
- Automated test suite
