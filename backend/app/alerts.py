"""
Alert Service
Manages alert storage and retrieval
"""
from datetime import datetime, timedelta, timezone
from typing import List, Optional, Dict
from collections import defaultdict
from .detection.core import SecurityAlert, SeverityLevel


class AlertService:
    """Service for managing alerts"""
    
    def __init__(self):
        self.alerts: List[SecurityAlert] = []
        self.alert_index: Dict[str, SecurityAlert] = {}
    
    def store_alert(self, alert: SecurityAlert) -> SecurityAlert:
        """Store an alert"""
        self.alerts.append(alert)
        self.alert_index[alert.alert_id] = alert
        return alert
    
    def get_alerts(
        self,
        limit: Optional[int] = None,
        offset: int = 0,
        severity: Optional[str] = None,
        attack_type: Optional[str] = None,
        source_ip: Optional[str] = None
    ) -> List[SecurityAlert]:
        """Get alerts with filtering"""
        filtered = self.alerts
        
        if severity:
            filtered = [a for a in filtered if a.severity_level.value == severity]
        
        if attack_type:
            filtered = [a for a in filtered if a.attack_type.value == attack_type]
        
        if source_ip:
            filtered = [a for a in filtered if a.source_ip == source_ip]
        
        # Sort by timestamp descending (handle mixed aware/naive datetimes safely)
        filtered.sort(
            key=lambda x: self._timestamp_sort_value(x.timestamp),
            reverse=True
        )
        
        if limit:
            return filtered[offset:offset + limit]
        return filtered[offset:]
    
    def get_alert_by_id(self, alert_id: str) -> Optional[SecurityAlert]:
        """Get alert by ID"""
        return self.alert_index.get(alert_id)
    
    def get_statistics(self) -> Dict:
        """Get alert statistics"""
        stats = {
            'total': len(self.alerts),
            'by_severity': defaultdict(int),
            'by_attack_type': defaultdict(int),
            'by_source_ip': defaultdict(int),
            'by_hour': defaultdict(int),
        }
        
        for alert in self.alerts:
            stats['by_severity'][alert.severity_level.value] += 1
            stats['by_attack_type'][alert.attack_type.value] += 1
            stats['by_source_ip'][alert.source_ip] += 1
            
            if alert.timestamp:
                hour = alert.timestamp.hour
                stats['by_hour'][hour] += 1
        
        return stats
    
    def get_top_attackers(self, limit: int = 10) -> List[Dict]:
        """Get top attacker IPs"""
        ip_counts = defaultdict(int)
        
        for alert in self.alerts:
            ip_counts[alert.source_ip] += 1
        
        sorted_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)
        return [
            {'ip': ip, 'count': count}
            for ip, count in sorted_ips[:limit]
        ]
    
    def get_recent_alerts(self, hours: int = 24, limit: int = 10) -> List[SecurityAlert]:
        """Get recent alerts"""
        cutoff = datetime.now(timezone.utc).timestamp() - timedelta(hours=hours).total_seconds()
        recent = [
            a for a in self.alerts
            if a.timestamp and self._timestamp_sort_value(a.timestamp) > cutoff
        ]
        recent.sort(key=lambda x: self._timestamp_sort_value(x.timestamp), reverse=True)
        return recent[:limit]
    
    def get_critical_alerts(self) -> List[SecurityAlert]:
        """Get critical severity alerts"""
        return [
            a for a in self.alerts
            if a.severity_level == SeverityLevel.CRITICAL
        ]
    
    def resolve_alert(self, alert_id: str) -> Optional[SecurityAlert]:
        """Mark alert as resolved"""
        alert = self.alert_index.get(alert_id)
        if alert:
            # In a real system, you'd update a database
            pass
        return alert
    
    def clear_old_alerts(self, days: int = 30):
        """Remove old alerts"""
        cutoff = datetime.now(timezone.utc).timestamp() - timedelta(days=days).total_seconds()
        self.alerts = [
            a for a in self.alerts
            if a.timestamp and self._timestamp_sort_value(a.timestamp) > cutoff
        ]
        # Rebuild index
        self.alert_index = {a.alert_id: a for a in self.alerts}

    @staticmethod
    def _timestamp_sort_value(ts: datetime | None) -> float:
        """Convert datetime to comparable unix timestamp."""
        if ts is None:
            return float("-inf")
        if ts.tzinfo is None:
            return ts.replace(tzinfo=timezone.utc).timestamp()
        return ts.astimezone(timezone.utc).timestamp()
