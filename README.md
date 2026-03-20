# 🛡️ AI-Powered SIEM (Security Information and Event Management)

A comprehensive, full-stack Security Information and Event Management (SIEM) platform designed to simulate a real-world Security Operations Center (SOC) environment. This system ingests security log data, analyzes it across multiple detection engines (including machine learning anomaly detection), and visualizes the results on a premium dark-themed dashboard.

---

## ✨ Key Features

### 🔍 5-Stage Multi-Engine Threat Detection
Every log ingested is processed through a robust pipeline of detection engines:
1. **Rule-Based Engine**: Detects brute force attempts, port scanning, and privilege escalation using predefined behavioral constraints.
2. **Signature-Based Engine**: Pattern matches known attack strings like SQL Injection (`' OR '1'='1`), XSS (`<script>`), Directory Traversal, and Command Injections.
3. **Machine Learning Anomaly Engine**: Uses an Unsupervised **Isolation Forest** model (trained on the CICIDS2017 dataset) to detect zero-day or statistically unusual traffic patterns based on top predictive features.
4. **Threat Intelligence Engine**: Cross-references IPs and user agents against known malicious actors, botnets, and proxy signatures.
5. **Event Correlation Engine**: Connects multiple distinct events together (e.g., successful privilege escalation immediately following multiple failed logins).

### 🖥️ Premium SOC Dashboard
- **Dark Mode UI**: Glassmorphism elements tailored for security analysts.
- **Real-Time Visualizations**: Interactive Recharts displaying Attack Type Distributions and Alert Timelines.
- **Log Explorer & Alerts Panel**: Searchable log database and filterable security alerts with custom severity badges (Critical, High, Medium, Low).
- **Manual Log Ingestion**: Beautifully styled drop-zone supporting **CSV**, **JSON**, and **NDJSON** formats.

---

## 🛠️ Technology Stack

| **Category** | **Technologies Used** |
| :--- | :--- |
| **Frontend** | Next.js (TypeScript), Tailwind CSS, Recharts, Lucide React |
| **Backend** | FastAPI (Python), Uvicorn |
| **Machine Learning**| Scikit-learn (Isolation Forest), Pandas, NumPy |
| **Data Processing** | Built-in Python JSON/CSV parsers with NDJSON fallback |

---

## 🚀 Quick Start Guide

You will need two separate terminal windows to run both the backend API and the frontend dashboard.

### 1. Start the Backend API
The backend acts as the brain of the SIEM, loading the machine learning models and processing the logs via FastAPI.

```bash
cd backend
# Use the provided virtual environment
source ../ml_env/bin/activate
# Start the server (runs on port 8000)
python3 main.py
```
> **Note:** The backend API and interactive swagger docs will be available at `http://localhost:8000/docs`.

### 2. Start the Frontend Dashboard
The frontend serves the Next.js React application.

```bash
cd frontend
# Install dependencies if you haven't already
npm install
# Start the development server (runs on port 3000)
npm run dev
```
> **Note:** Access the dashboard by navigating to `http://localhost:3000` in your browser.

---

## 🧪 Testing with Sample Data
The project includes pre-built sample data mimicking real-world traffic and cyber-attacks.

1. Navigate to **http://localhost:3000/upload** (Upload Logs page).
2. Upload either of the provided sample datasets from the `datasets/` folder:
   - `sample_security_logs.csv` (85+ logs featuring 10+ attack vectors)
   - `windows.json` (13 logs mimicking native Windows Event Viewer schema)
3. Navigate to the **Dashboard** or **Alerts** page to view the detected threats!

---

## 📁 System Architecture

```text
ai-powered-siem/
├── backend/
│   ├── app/
│   │   ├── api/routes.py            # FastAPI endpoints (Upload, Stats, Logs)
│   │   └── detection/               # The 5 Detection Engines & Pipeline
│   ├── ml_models/                   # Pickled Isolation Forest & Scalers
│   └── main.py                      # Server Entrypoint
├── frontend/
│   ├── app/                         # Next.js App Router (Pages & Layouts)
│   └── src/components/              # Reusable React UI Components
│       ├── AlertCard.tsx
│       ├── Charts.tsx
│       ├── Dashboard.tsx
│       ├── LogUploader.tsx
│       └── Navbar.tsx
└── datasets/                        # Attack simulation logs
```

---
*Developed as a portfolio demonstration of Full-Stack Architecture, Applied Machine Learning, and Cybersecurity Engineering.*
