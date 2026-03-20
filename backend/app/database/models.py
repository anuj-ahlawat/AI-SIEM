"""
Database Models
"""
from datetime import datetime
from typing import Optional, List
from dataclasses import dataclass


@dataclass
class LogModel:
    """Database log model"""
    id: Optional[int] = None
    timestamp: Optional[datetime] = None
    source_ip: str = ""
    destination_ip: Optional[str] = None
    username: Optional[str] = None
    event_type: Optional[str] = None
    port: Optional[int] = None
    status: Optional[str] = None
    request: Optional[str] = None
    response_code: Optional[int] = None
    user_agent: Optional[str] = None
    method: Optional[str] = None
    raw_log: Optional[str] = None
    created_at: Optional[datetime] = None


@dataclass
class AlertModel:
    """Database alert model"""
    id: Optional[int] = None
    alert_id: str = ""
    attack_type: str = ""
    severity_level: str = ""
    source_ip: str = ""
    destination_ip: Optional[str] = None
    timestamp: Optional[datetime] = None
    description: str = ""
    recommended_action: str = ""
    affected_username: Optional[str] = None
    detection_engine: str = ""
    confidence_score: float = 0.0
    resolved: bool = False
    created_at: Optional[datetime] = None
