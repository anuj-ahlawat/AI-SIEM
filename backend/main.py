"""
Main FastAPI Application
"""
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import os
from pathlib import Path
from dotenv import load_dotenv

# Load backend/.env before importing routes/services
BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

from app.api.routes import router

# Create FastAPI app
app = FastAPI(
    title="AI-Powered SIEM Threat Detection Platform",
    description="Security Information and Event Management system with ML-based threat detection",
    version="1.0.0",
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=os.getenv("CORS_ORIGINS", "http://localhost:3000,http://localhost:8000").split(","),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routes
app.include_router(router, prefix="/api", tags=["SIEM"])


@app.get("/")
async def root():
    """Root endpoint"""
    return {
        "message": "AI-Powered SIEM Threat Detection Platform",
        "docs": "/docs",
        "openapi": "/openapi.json"
    }


@app.get("/api/info")
async def info():
    """API information"""
    return {
        "name": "AI-Powered SIEM",
        "version": "1.0.0",
        "detection_engines": [
            "Threat Intelligence",
            "Signature-Based Detection",
            "Rule-Based Detection",
            "Event Correlation",
            "ML Anomaly Detection",
        ],
        "supported_formats": ["csv", "json", "txt"],
        "endpoints": [
            "/api/upload-logs",
            "/api/alerts",
            "/api/logs",
            "/api/dashboard/stats",
            "/api/recent-alerts",
            "/api/search",
        ]
    }


@app.get("/api")
async def api_root():
    """API root endpoint"""
    return {
        "message": "AI-Powered SIEM API is running",
        "info": "/api/info",
        "health": "/api/health",
        "docs": "/docs"
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=int(os.getenv("PORT", "8000")),
        reload=True
    )
