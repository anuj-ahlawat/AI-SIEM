# AI-Powered SIEM Threat Detection Platform

A full-stack mini SIEM/SOC platform built with FastAPI + Next.js that ingests security logs, runs hybrid threat detection, generates alerts, and provides analyst-friendly dashboards and AI-assisted incident explanations.

## Project Scope

This project simulates core capabilities from enterprise SIEM tools (Splunk/QRadar/Sentinel style) in a modular, portfolio-ready architecture:

- Multi-source ingestion (manual upload + agent ingestion API)
- Hybrid detection (rules, signatures, threat intel, event correlation, ML anomaly)
- Alert generation with severity and response guidance
- SOC dashboard for monitoring, alert triage, and log exploration
- AI SOC Assistant (Groq-backed) for attack explanation and mitigation steps

## Tech Stack

- Frontend: Next.js, TypeScript, TailwindCSS, Recharts
- Backend: FastAPI, Pydantic, Python
- Data/ML: Pandas, NumPy, scikit-learn (Isolation Forest)
- Integration-ready: PostgreSQL model scaffolding, agent ingestion endpoint

## Architecture

```text
Frontend (Upload / Dashboard / Alerts / Logs)
        |
        v
FastAPI API Layer
        |
        v
Log Parser (CSV/JSON/TXT or structured agent logs)
        |
        v
Detection Pipeline Orchestrator
  - Threat Intelligence Engine
  - Signature-Based Engine
  - Rule-Based Engine
  - Event Correlation Engine
  - ML Anomaly Engine
        |
        v
Alert Service + Log Service
        |
        v
Dashboard APIs + AI SOC Assistant API
```

## Detection Coverage

### Authentication Attacks
- Brute force
- Unauthorized login
- Privilege escalation
- Correlated compromise chains

### Web Attacks
- SQL injection
- Cross-site scripting (XSS)
- Command injection
- Directory traversal

### Network / Behavior Attacks
- Port scanning
- Suspicious traffic spikes
- Lateral movement patterns
- Data exfiltration indicators

### Threat Intel + ML
- Known malicious IP/domain/user-agent indicators
- Isolation Forest anomaly detection over extracted log features

## API Endpoints

### Ingestion & Analysis
- `POST /api/upload-logs` (manual upload payload)
- `POST /api/analyze-logs` (analysis alias endpoint)
- `POST /api/ingest-agent` (structured logs from log agent)

### Alert & Log Access
- `GET /api/alerts`
- `GET /api/alerts/critical`
- `GET /api/recent-alerts`
- `GET /api/logs`
- `GET /api/search`

### Dashboard & Health
- `GET /api/dashboard/stats`
- `GET /api/health`

### AI SOC Assistant
- `POST /api/soc-assistant/explain-alert`

## Frontend Features

- Unified dark SOC UI with shared navbar
- Security overview cards (logs, alerts, critical/high counts)
- Attack-type and timeline visualizations
- Top attacker IP table with risk level tags
- Alert stream with severity filters
- AI SOC Assistant button on each alert card
- Log explorer with search/filter workflow
- Upload + analysis result view with detected threat cards

## Project Structure

```text
ai-powered-siem/
├── backend/
│   ├── main.py
│   ├── requirements.txt
│   └── app/
│       ├── api/routes.py
│       ├── detection/
│       │   ├── core.py
│       │   ├── log_parser.py
│       │   ├── rule_engine.py
│       │   ├── signature_engine.py
│       │   ├── anomaly_detection.py
│       │   ├── threat_intelligence.py
│       │   └── alert_engine.py
│       ├── models/schemas.py
│       ├── logs.py
│       ├── alerts.py
│       └── soc_assistant.py
├── frontend/
│   ├── app/
│   │   ├── page.tsx
│   │   ├── dashboard/page.tsx
│   │   ├── alerts/page.tsx
│   │   ├── logs/page.tsx
│   │   └── upload/page.tsx
│   └── src/
│       ├── components/
│       └── lib/
├── agents/log_agent.py
└── datasets/sample_security_logs.csv
```

## Setup Instructions

### 1) Backend

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload
```

Backend URL: `http://localhost:8000`  
OpenAPI docs: `http://localhost:8000/docs`

### 2) Frontend

```bash
cd frontend
npm install
npm run dev
```

Frontend URL: `http://localhost:3000`

### 3) Environment Variables

Backend `.env` (optional example):

```env
PORT=8000
CORS_ORIGINS=http://localhost:3000,http://localhost:8000
GROQ_API_KEY=your_key_here
GROQ_MODEL=llama-3.1-8b-instant
```

Frontend `.env.local`:

```env
NEXT_PUBLIC_API_URL=http://localhost:8000/api
```

## Sample Run (Manual Upload)

1. Open `/upload` in the frontend
2. Upload `datasets/sample_security_logs.csv`
3. Review generated alerts and confidence
4. Open `/dashboard` and `/alerts` for SOC monitoring
5. Use **AI SOC Assistant** on an alert for explanation/mitigation

## Log Agent Flow

The included `agents/log_agent.py` watches server logs and sends structured batches to:

- `POST /api/ingest-agent`

This endpoint reuses the same parser + detection pipeline as manual ingestion.

## Current Status

- Implemented: full ingestion-to-alert pipeline, modular detection engines, SOC dashboard/UI, AI SOC assistant integration
- Ready next: PostgreSQL persistence, auth/RBAC, websocket live stream, external threat intel API connectors

## License

For academic, research, and portfolio use.

