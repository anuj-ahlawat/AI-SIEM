"""
Pydantic schemas for API requests/responses
"""
from datetime import datetime
from typing import Optional, List
from pydantic import BaseModel, Field


class LogEntry(BaseModel):
    """Log entry schema"""
    timestamp: datetime
    source_ip: str
    destination_ip: Optional[str] = None
    username: Optional[str] = None
    event_type: Optional[str] = None
    port: Optional[int] = None
    status: Optional[str] = None
    request: Optional[str] = None
    response_code: Optional[int] = None
    user_agent: Optional[str] = None
    method: Optional[str] = None
    action: Optional[str] = None
    raw_log: Optional[str] = None


class AlertSchema(BaseModel):
    """Alert response schema"""
    alert_id: str
    attack_type: str
    severity_level: str
    source_ip: str
    destination_ip: Optional[str] = None
    timestamp: datetime
    description: str
    recommended_action: str
    affected_username: Optional[str] = None
    detection_engine: str
    confidence_score: float


class UploadLogsRequest(BaseModel):
    """Upload logs request"""
    file_content: str = Field(..., description="File content")
    file_format: str = Field(..., description="File format: csv, json, or txt")
    file_name: str = Field(..., description="Original filename")


class AnalysisResult(BaseModel):
    """Analysis result schema"""
    logs_processed: int
    alerts_generated: int
    alerts: List[AlertSchema]
    statistics: dict


class AgentIngestRequest(BaseModel):
    """Automatic log-agent ingestion request"""
    logs: List[dict] = Field(..., description="Structured log entries from agent")
    source: str = Field(default="log-agent", description="Ingestion source label")


class SOCExplanationRequest(BaseModel):
    """Request to explain a security alert"""
    attack_type: str
    severity_level: str
    source_ip: str
    description: str
    recommended_action: str


class SOCExplanationResponse(BaseModel):
    """LLM-generated explanation for SOC analysts"""
    summary: str
    likely_cause: str
    mitigation_steps: List[str]
    containment_priority: str


class DashboardStats(BaseModel):
    """Dashboard statistics schema"""
    total_logs: int
    total_alerts: int
    critical_alerts: int
    high_alerts: int
    medium_alerts: int
    low_alerts: int
    top_attack_types: List[dict]
    top_attacker_ips: List[dict]
    alerts_by_hour: List[dict]


class RecentAlert(BaseModel):
    """Recent alert schema"""
    id: Optional[int] = None
    alert_id: str
    attack_type: str
    severity_level: str
    source_ip: str
    timestamp: datetime
    description: str
