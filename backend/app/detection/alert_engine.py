"""
Event Correlation Engine
Detects complex attacks by correlating multiple events
"""
from datetime import datetime, timedelta
from typing import Optional, List, Dict
from collections import defaultdict
from .core import DetectionEngine, SecurityLog, SecurityAlert, AttackType, SeverityLevel


class EventCorrelationEngine(DetectionEngine):
    """Event correlation for detecting complex attacks"""
    
    def __init__(self, time_window_minutes: int = 10):
        self.time_window = timedelta(minutes=time_window_minutes)
        self.event_history: Dict[str, List[Dict]] = defaultdict(list)
        self.correlation_patterns = self._define_patterns()
    
    def detect(self, log: SecurityLog) -> Optional[SecurityAlert]:
        """Detect correlated attack patterns"""
        
        # Store event in history
        self._add_to_history(log)
        
        # Check for correlation patterns
        for pattern_name, pattern_func in self.correlation_patterns.items():
            alert = pattern_func(log)
            if alert:
                return alert
        
        return None
    
    def _add_to_history(self, log: SecurityLog):
        """Add log event to correlation history"""
        key = log.source_ip
        
        self.event_history[key].append({
            'timestamp': log.timestamp,
            'event_type': log.event_type,
            'status': log.status,
            'username': log.username,
            'port': log.port,
            'request': log.request,
        })
        
        # Clean up old events outside time window
        cutoff = log.timestamp - self.time_window
        self.event_history[key] = [
            event for event in self.event_history[key]
            if event['timestamp'] > cutoff
        ]
    
    def _define_patterns(self) -> Dict[str, callable]:
        """Define correlation patterns"""
        return {
            'account_compromise': self._detect_account_compromise,
            'privilege_escalation_chain': self._detect_escalation_chain,
            'data_exfiltration': self._detect_data_exfiltration,
            'lateral_movement': self._detect_lateral_movement,
        }
    
    def _detect_account_compromise(self, log: SecurityLog) -> Optional[SecurityAlert]:
        """
        Pattern: Multiple failed logins -> successful login -> privilege escalation
        """
        if not log.username or log.source_ip not in self.event_history:
            return None
        
        history = self.event_history[log.source_ip]
        if len(history) < 3:
            return None
        
        # Count failed logins
        failed_count = sum(
            1 for e in history
            if e['status'] and e['status'].lower() in ['failed', 'failure', '401']
        )
        
        # Check for successful login followed by privilege change
        success_found = any(
            e['status'] and e['status'].lower() in ['success', 'ok', '200']
            for e in history[-5:]
        )
        
        privilege_change = any(
            'privilege' in (e['event_type'] or '').lower() or
            'role' in (e['event_type'] or '').lower()
            for e in history[-3:]
        )
        
        if failed_count >= 3 and success_found and privilege_change:
            return self._create_alert(
                attack_type=AttackType.PRIVILEGE_ESCALATION,
                source_ip=log.source_ip,
                severity=SeverityLevel.CRITICAL,
                description="Account compromise pattern detected: failed logins → success → privilege escalation",
                recommendation="Immediately reset user credentials and investigate all access from this account"
            )
        
        return None
    
    def _detect_escalation_chain(self, log: SecurityLog) -> Optional[SecurityAlert]:
        """
        Pattern: Multiple privilege escalation attempts from same source
        """
        if log.source_ip not in self.event_history:
            return None
        
        history = self.event_history[log.source_ip]
        
        escalation_count = sum(
            1 for e in history
            if 'privilege' in (e['event_type'] or '').lower()
        )
        
        if escalation_count >= 3:
            return self._create_alert(
                attack_type=AttackType.PRIVILEGE_ESCALATION,
                source_ip=log.source_ip,
                severity=SeverityLevel.CRITICAL,
                description="Privilege escalation chain detected: multiple escalation attempts",
                recommendation="Block source, revoke elevated privileges, and conduct forensic analysis"
            )
        
        return None
    
    def _detect_data_exfiltration(self, log: SecurityLog) -> Optional[SecurityAlert]:
        """
        Pattern: Large outbound data transfer + unusual destination
        """
        if log.source_ip not in self.event_history:
            return None
        
        history = self.event_history[log.source_ip]
        
        # Check for large requests or responses
        large_transfers = sum(
            1 for e in history
            if e['request'] and len(e['request']) > 5000
        )
        
        # Check for outbound to unusual ports
        unusual_ports = sum(
            1 for e in history
            if e['port'] and e['port'] > 10000
        )
        
        if large_transfers >= 2 and unusual_ports >= 2:
            return self._create_alert(
                attack_type=AttackType.SUSPICIOUS_TRAFFIC,
                source_ip=log.source_ip,
                severity=SeverityLevel.HIGH,
                description="Data exfiltration pattern detected: large transfers to unusual ports",
                recommendation="Block outbound traffic, review transferred data, and conduct incident response"
            )
        
        return None
    
    def _detect_lateral_movement(self, log: SecurityLog) -> Optional[SecurityAlert]:
        """
        Pattern: Access from one user to multiple systems in short time
        """
        if not log.username or log.source_ip not in self.event_history:
            return None
        
        history = self.event_history[log.source_ip]
        
        # Count unique destinations accessed
        unique_destinations = set()
        for e in history:
            if e['username'] == log.username:
                # In a real system, track destination systems
                unique_destinations.add(e.get('port', 0))
        
        if len(unique_destinations) >= 5:
            return self._create_alert(
                attack_type=AttackType.SUSPICIOUS_TRAFFIC,
                source_ip=log.source_ip,
                severity=SeverityLevel.HIGH,
                description=f"Lateral movement pattern detected: user {log.username} accessing multiple systems",
                recommendation="Investigate user activity, isolate systems, and check for compromise"
            )
        
        return None
    
    def _create_alert(
        self,
        attack_type: AttackType,
        source_ip: str,
        severity: SeverityLevel,
        description: str,
        recommendation: str
    ) -> SecurityAlert:
        """Create correlation alert"""
        return SecurityAlert(
            alert_id=f"CORR_{source_ip}_{datetime.utcnow().timestamp()}",
            attack_type=attack_type,
            severity_level=severity,
            source_ip=source_ip,
            description=description,
            recommended_action=recommendation,
            detection_engine="Event Correlation",
            confidence_score=0.92
        )
    
    def get_name(self) -> str:
        return "Event Correlation Engine"
