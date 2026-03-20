"""
Log Agent - Lightweight Python Log Monitor
Monitors server logs and sends them to SIEM backend via API
Future feature for automatic log ingestion
"""
import os
import time
import requests
import json
from datetime import datetime
from pathlib import Path
from typing import List, Dict
import logging

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class LogAgent:
    """Log monitoring and ingestion agent"""
    
    def __init__(
        self,
        backend_url: str = "http://localhost:8000/api",
        log_paths: List[str] = None,
        poll_interval: int = 5,
        batch_size: int = 50
    ):
        self.backend_url = backend_url
        self.poll_interval = poll_interval
        self.batch_size = batch_size
        self.log_paths = log_paths or [
            "/var/log/auth.log",
            "/var/log/syslog",
            "/var/log/apache2/access.log",
            "/var/log/nginx/access.log",
        ]
        self.file_offsets = {}
        self.session = requests.Session()
    
    def start(self):
        """Start the log monitoring agent"""
        logger.info("Starting Log Agent")
        logger.info(f"Monitoring log files: {self.log_paths}")
        logger.info(f"Backend URL: {self.backend_url}")
        
        try:
            while True:
                self._collect_and_send_logs()
                time.sleep(self.poll_interval)
        except KeyboardInterrupt:
            logger.info("Log Agent stopped")
        except Exception as e:
            logger.error(f"Error in log agent: {e}")
    
    def _collect_and_send_logs(self):
        """Collect logs from monitored files and send to backend"""
        all_logs = []
        
        for log_path in self.log_paths:
            if not os.path.exists(log_path):
                continue
            
            try:
                logs = self._read_new_logs(log_path)
                all_logs.extend(logs)
            except Exception as e:
                logger.error(f"Error reading {log_path}: {e}")
        
        if all_logs:
            self._send_logs_to_backend(all_logs)
    
    def _read_new_logs(self, log_path: str) -> List[Dict]:
        """Read new log entries from file"""
        logs = []
        
        try:
            file_size = os.path.getsize(log_path)
            last_offset = self.file_offsets.get(log_path, 0)
            
            if last_offset > file_size:
                # File was rotated
                last_offset = 0
            
            with open(log_path, 'r', encoding='utf-8', errors='ignore') as f:
                f.seek(last_offset)
                
                for line in f:
                    line = line.strip()
                    if line:
                        log = self._parse_log_line(line, log_path)
                        if log:
                            logs.append(log)
                
                self.file_offsets[log_path] = f.tell()
        
        except Exception as e:
            logger.error(f"Error reading logs from {log_path}: {e}")
        
        return logs
    
    def _parse_log_line(self, line: str, log_path: str) -> Dict:
        """Parse a log line into structured format"""
        # Simple syslog parsing
        parts = line.split()
        
        parsed = {
            'timestamp': datetime.utcnow().isoformat(),
            'source_file': log_path,
            'raw_log': line,
        }
        
        # Try to extract common fields
        for part in parts:
            if self._is_ip_address(part):
                parsed['source_ip'] = part
                break
        
        if not parsed.get('source_ip'):
            parsed['source_ip'] = 'unknown'
        
        # Extract event type from log content
        if 'Failed' in line or 'failed' in line:
            parsed['event_type'] = 'failed_login'
            parsed['status'] = 'failed'
        elif 'Accepted' in line or 'success' in line.lower():
            parsed['event_type'] = 'successful_login'
            parsed['status'] = 'success'
        elif 'Invalid' in line:
            parsed['event_type'] = 'invalid_request'
            parsed['status'] = 'failed'
        else:
            parsed['event_type'] = 'system_event'
        
        return parsed
    
    def _send_logs_to_backend(self, logs: List[Dict]):
        """Send logs to SIEM backend"""
        try:
            # Convert to CSV format for upload
            csv_content = self._convert_to_csv(logs)
            
            payload = {
                'file_content': csv_content,
                'file_format': 'csv',
                'file_name': 'agent_logs.csv'
            }
            
            response = self.session.post(
                f"{self.backend_url}/upload-logs",
                json=payload,
                timeout=10
            )
            
            if response.status_code == 200:
                result = response.json()
                logger.info(
                    f"Sent {len(logs)} logs, "
                    f"generated {result.get('alerts_generated', 0)} alerts"
                )
            else:
                logger.error(f"Backend error: {response.status_code}")
        
        except requests.exceptions.RequestException as e:
            logger.error(f"Failed to send logs to backend: {e}")
        except Exception as e:
            logger.error(f"Error sending logs: {e}")
    
    def _convert_to_csv(self, logs: List[Dict]) -> str:
        """Convert logs to CSV format"""
        import csv
        from io import StringIO
        
        if not logs:
            return ""
        
        output = StringIO()
        fieldnames = set()
        
        # Collect all fieldnames
        for log in logs:
            fieldnames.update(log.keys())
        
        fieldnames = sorted(list(fieldnames))
        
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(logs)
        
        return output.getvalue()
    
    @staticmethod
    def _is_ip_address(text: str) -> bool:
        """Check if text is an IP address"""
        parts = text.split('.')
        if len(parts) != 4:
            return False
        
        try:
            return all(0 <= int(part) <= 255 for part in parts)
        except ValueError:
            return False


def main():
    """Main entry point"""
    backend_url = os.getenv("SIEM_BACKEND_URL", "http://localhost:8000/api")
    
    agent = LogAgent(
        backend_url=backend_url,
        poll_interval=int(os.getenv("POLL_INTERVAL", "5")),
        batch_size=int(os.getenv("BATCH_SIZE", "50"))
    )
    
    agent.start()


if __name__ == "__main__":
    main()
