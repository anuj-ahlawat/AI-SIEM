"""
Detection Pipeline Manager
Orchestrates all detection engines
"""
from typing import List, Optional
from .core import SecurityLog, SecurityAlert, DetectionEngine
from .rule_engine import RuleBasedDetectionEngine
from .signature_engine import SignatureBasedDetectionEngine
from .anomaly_detection import AnomalyDetectionEngine
from .threat_intelligence import ThreatIntelligenceEngine
from .alert_engine import EventCorrelationEngine


class DetectionPipeline:
    """Orchestrates all detection engines"""
    
    def __init__(self):
        self.engines: List[DetectionEngine] = [
            ThreatIntelligenceEngine(),
            SignatureBasedDetectionEngine(),
            RuleBasedDetectionEngine(),
            EventCorrelationEngine(),
            AnomalyDetectionEngine(),
        ]
        self.alerts: List[SecurityAlert] = []
    
    def detect(self, log: SecurityLog) -> List[SecurityAlert]:
        """Run log through all detection engines"""
        detected_alerts = []
        seen = set()
        
        for engine in self.engines:
            try:
                alert = engine.detect(log)
                if alert:
                    key = (alert.attack_type.value, alert.source_ip, alert.detection_engine)
                    if key not in seen:
                        detected_alerts.append(alert)
                        seen.add(key)
            except Exception as e:
                print(f"Error in {engine.get_name()}: {e}")
        
        self.alerts.extend(detected_alerts)
        return detected_alerts
    
    def process_batch(self, logs: List[SecurityLog]) -> List[SecurityAlert]:
        """Process multiple logs"""
        all_alerts = []
        for log in logs:
            alerts = self.detect(log)
            all_alerts.extend(alerts)
        
        return all_alerts
    
    def get_alerts(self, limit: Optional[int] = None) -> List[SecurityAlert]:
        """Get stored alerts"""
        if limit:
            return self.alerts[-limit:]
        return self.alerts
    
    def clear_alerts(self):
        """Clear alert history"""
        self.alerts = []
    
    def add_engine(self, engine: DetectionEngine):
        """Add custom detection engine"""
        self.engines.append(engine)
    
    def get_statistics(self) -> dict:
        """Get detection statistics"""
        severity_counts = {}
        attack_type_counts = {}
        
        for alert in self.alerts:
            # Count by severity
            severity = alert.severity_level.value
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
            
            # Count by attack type
            attack = alert.attack_type.value
            attack_type_counts[attack] = attack_type_counts.get(attack, 0) + 1
        
        return {
            'total_alerts': len(self.alerts),
            'by_severity': severity_counts,
            'by_attack_type': attack_type_counts,
            'critical_alerts': len([a for a in self.alerts if a.severity_level.value == 'Critical']),
            'high_alerts': len([a for a in self.alerts if a.severity_level.value == 'High']),
        }
