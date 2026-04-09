"""
Rule-Based Detection Engine
Detects attacks using predefined rules and patterns
"""
from datetime import datetime, timedelta
from typing import List, Optional, Dict
from collections import defaultdict
from .core import DetectionEngine, SecurityLog, SecurityAlert, AttackType, SeverityLevel


class RuleBasedDetectionEngine(DetectionEngine):
    """Rule-based detection for known attack patterns"""
    
    def __init__(self):
        self.failed_logins: Dict[str, List[datetime]] = defaultdict(list)
        self.port_scans: Dict[str, List[int]] = defaultdict(list)
        self.login_history: Dict[str, List[Dict]] = defaultdict(list)
        self.last_brute_force_alert: Dict[str, datetime] = {}  # Per-IP cooldown tracker
        self.brute_force_threshold = 15  # Raised from 5 — 5 was too sensitive for normal ops
        self.time_window = timedelta(minutes=5)
        self.alert_cooldown = timedelta(minutes=10)  # Don't re-alert same IP within 10 min
    
    def detect(self, log: SecurityLog) -> Optional[SecurityAlert]:
        """Detect threats using rules"""
        alerts = []
        
        # Check for brute force attacks
        if self._is_brute_force(log):
            alerts.append(self._create_alert(
                attack_type=AttackType.BRUTE_FORCE,
                source_ip=log.source_ip,
                severity=SeverityLevel.HIGH,
                description=f"Multiple failed login attempts from {log.source_ip}",
                recommendation="Block IP temporarily and enforce stronger authentication"
            ))
        
        # Check for privilege escalation
        if self._is_privilege_escalation(log):
            alerts.append(self._create_alert(
                attack_type=AttackType.PRIVILEGE_ESCALATION,
                source_ip=log.source_ip,
                severity=SeverityLevel.CRITICAL,
                description=f"Privilege escalation detected for user {log.username}",
                recommendation="Immediately investigate user activity and revoke excess privileges"
            ))
        
        # Check for port scanning
        if self._is_port_scan(log):
            alerts.append(self._create_alert(
                attack_type=AttackType.PORT_SCANNING,
                source_ip=log.source_ip,
                severity=SeverityLevel.MEDIUM,
                description=f"Port scanning detected from {log.source_ip}",
                recommendation="Block source IP and enable firewall rules"
            ))
        
        # Check for unauthorized login
        if self._is_unauthorized_login(log):
            alerts.append(self._create_alert(
                attack_type=AttackType.UNAUTHORIZED_LOGIN,
                source_ip=log.source_ip,
                severity=SeverityLevel.HIGH,
                description=f"Login from unusual location: {log.source_ip}",
                recommendation="Enable MFA and verify user identity"
            ))
        
        return alerts[0] if alerts else None
    
    def _is_brute_force(self, log: SecurityLog) -> bool:
        """Detect brute force attacks"""
        # Skip 'unknown' source IPs — these are macOS/Linux system log lines
        # with no real IP (e.g. bundle failures, daemon retries) that falsely
        # accumulate as a single 'unknown' attacker.
        if not log.source_ip or log.source_ip.lower() in ('unknown', '', 'localhost', '127.0.0.1'):
            return False

        if log.status and log.status.lower() in ['failed', 'failure', '401', '403']:
            self.failed_logins[log.source_ip].append(log.timestamp)

            # Remove old entries outside time window
            cutoff = log.timestamp - self.time_window
            self.failed_logins[log.source_ip] = [
                ts for ts in self.failed_logins[log.source_ip] if ts > cutoff
            ]

            if len(self.failed_logins[log.source_ip]) >= self.brute_force_threshold:
                # Enforce per-IP cooldown: don't re-fire alert if one was already
                # raised for this IP within the cooldown window.
                last = self.last_brute_force_alert.get(log.source_ip)
                if last is None or (log.timestamp - last) >= self.alert_cooldown:
                    self.last_brute_force_alert[log.source_ip] = log.timestamp
                    return True
        return False
    
    def _is_privilege_escalation(self, log: SecurityLog) -> bool:
        """Detect privilege escalation"""
        if not log.username:
            return False
        
        self.login_history[log.username].append({
            'timestamp': log.timestamp,
            'ip': log.source_ip,
            'action': log.action or log.event_type
        })
        
        # Keep last 10 records
        if len(self.login_history[log.username]) > 10:
            self.login_history[log.username].pop(0)
        
        # Check for role change patterns
        if 'privilege' in (log.action or '').lower() or 'role' in (log.action or '').lower():
            if log.status and log.status.lower() in ['success', '200']:
                return True
        
        return False
    
    def _is_port_scan(self, log: SecurityLog) -> bool:
        """Detect port scanning activity"""
        if log.port:
            self.port_scans[log.source_ip].append(log.port)
            
            # Keep last 20 port attempts
            if len(self.port_scans[log.source_ip]) > 20:
                self.port_scans[log.source_ip].pop(0)
            
            # Check for unusual port diversity
            unique_ports = len(set(self.port_scans[log.source_ip]))
            if unique_ports >= 10:
                return True
        
        return False
    
    def _is_unauthorized_login(self, log: SecurityLog) -> bool:
        """Detect unusual login locations"""
        # Simple heuristic: if login from private IP to public service
        if log.source_ip.startswith('192.168') or log.source_ip.startswith('10.'):
            return False
        
        if log.event_type and 'login' in log.event_type.lower():
            if log.status and log.status.lower() in ['success', '200']:
                # Check if user logged in from unusual location previously
                if log.username in self.login_history:
                    previous_ips = set(entry['ip'] for entry in self.login_history[log.username])
                    if log.source_ip not in previous_ips and len(previous_ips) > 0:
                        return True
        
        return False
    
    def _create_alert(
        self,
        attack_type: AttackType,
        source_ip: str,
        severity: SeverityLevel,
        description: str,
        recommendation: str
    ) -> SecurityAlert:
        """Create a security alert"""
        return SecurityAlert(
            alert_id=f"{attack_type.value}_{source_ip}_{datetime.utcnow().timestamp()}",
            attack_type=attack_type,
            severity_level=severity,
            source_ip=source_ip,
            description=description,
            recommended_action=recommendation,
            detection_engine="Rule-Based Detection",
            confidence_score=0.85
        )
    
    def get_name(self) -> str:
        return "Rule-Based Detection Engine"
