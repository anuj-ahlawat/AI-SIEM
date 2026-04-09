"""
Log Service
Manages log storage and retrieval
"""
from datetime import datetime, timezone
from typing import List, Optional, Dict
from .detection.core import SecurityLog


class LogService:
    """Service for managing logs"""
    
    def __init__(self):
        self.logs: List[SecurityLog] = []
    
    def store_logs(self, logs: List[SecurityLog]) -> int:
        """Store logs"""
        self.logs.extend(logs)
        return len(logs)
    
    def get_logs(
        self,
        limit: Optional[int] = None,
        offset: int = 0,
        source_ip: Optional[str] = None,
        username: Optional[str] = None
    ) -> List[SecurityLog]:
        """Get logs with filtering"""
        filtered = self.logs
        
        if source_ip:
            filtered = [l for l in filtered if l.source_ip == source_ip]
        
        if username:
            filtered = [l for l in filtered if l.username == username]
        
        # Sort by timestamp descending (handle mixed aware/naive datetimes safely)
        filtered.sort(key=lambda x: self._timestamp_sort_value(x.timestamp), reverse=True)
        
        if limit:
            return filtered[offset:offset + limit]
        return filtered[offset:]
    
    def get_logs_count(self) -> int:
        """Get total log count"""
        return len(self.logs)
    
    def search_logs(self, query: str) -> List[SecurityLog]:
        """Search logs by text"""
        query_lower = query.lower()
        return [
            log for log in self.logs
            if (
                query_lower in log.source_ip.lower() or
                (log.username and query_lower in log.username.lower()) or
                (log.request and query_lower in log.request.lower()) or
                (log.raw_log and query_lower in log.raw_log.lower())
            )
        ]
    
    def get_logs_by_source_ip(self, source_ip: str) -> List[SecurityLog]:
        """Get all logs from source IP"""
        return [l for l in self.logs if l.source_ip == source_ip]
    
    def clear_old_logs(self, days: int = 30):
        """Remove old logs"""
        from datetime import timedelta
        cutoff = datetime.now(timezone.utc).timestamp() - timedelta(days=days).total_seconds()
        self.logs = [
            l for l in self.logs
            if self._timestamp_sort_value(l.timestamp) > cutoff
        ]

    @staticmethod
    def _timestamp_sort_value(ts: datetime) -> float:
        """Convert datetime to comparable unix timestamp."""
        if ts.tzinfo is None:
            return ts.replace(tzinfo=timezone.utc).timestamp()
        return ts.astimezone(timezone.utc).timestamp()
