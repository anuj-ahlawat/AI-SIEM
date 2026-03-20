"""
SIEM Detection Engine - Core Module
"""
from enum import Enum
from datetime import datetime
from typing import Optional, List, Dict, Any
from dataclasses import dataclass, asdict
from abc import ABC, abstractmethod


class SeverityLevel(str, Enum):
    """Alert severity levels"""
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


class AttackType(str, Enum):
    """Attack type enumeration"""
    # Authentication attacks
    BRUTE_FORCE = "Brute Force"
    PASSWORD_SPRAYING = "Password Spraying"
    CREDENTIAL_STUFFING = "Credential Stuffing"
    UNAUTHORIZED_LOGIN = "Unauthorized Login"
    PRIVILEGE_ESCALATION = "Privilege Escalation"
    
    # Web attacks
    SQL_INJECTION = "SQL Injection"
    XSS = "Cross-Site Scripting"
    COMMAND_INJECTION = "Command Injection"
    DIRECTORY_TRAVERSAL = "Directory Traversal"
    
    # Network attacks
    PORT_SCANNING = "Port Scanning"
    DDOS_ATTEMPT = "DDoS Attempt"
    SUSPICIOUS_TRAFFIC = "Suspicious Traffic Spike"
    
    # Malware behavior
    SUSPICIOUS_PROCESS = "Suspicious Process Execution"
    SUSPICIOUS_FILE_ACCESS = "Suspicious File Access"
    
    # Insider threats
    ABNORMAL_FILE_ACCESS = "Abnormal File Access"
    UNUSUAL_LOGIN_LOCATION = "Unusual Login Location"


@dataclass
class SecurityLog:
    """Security log data structure"""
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
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary"""
        return asdict(self)


@dataclass
class SecurityAlert:
    """Security alert structure"""
    alert_id: str
    attack_type: AttackType
    severity_level: SeverityLevel
    source_ip: str
    destination_ip: Optional[str] = None
    timestamp: Optional[datetime] = None
    description: str = ""
    recommended_action: str = ""
    affected_username: Optional[str] = None
    affected_port: Optional[int] = None
    detection_engine: str = ""
    confidence_score: float = 0.0
    related_logs: List[int] = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.utcnow()
        if self.related_logs is None:
            self.related_logs = []
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary"""
        data = asdict(self)
        data['attack_type'] = self.attack_type.value
        data['severity_level'] = self.severity_level.value
        if self.timestamp:
            data['timestamp'] = self.timestamp.isoformat()
        return data


class DetectionEngine(ABC):
    """Abstract base class for detection engines"""
    
    @abstractmethod
    def detect(self, log: SecurityLog) -> Optional[SecurityAlert]:
        """Detect threats in a security log"""
        pass
    
    @abstractmethod
    def get_name(self) -> str:
        """Get engine name"""
        pass
