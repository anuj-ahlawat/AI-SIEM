"""
Log Agent - Lightweight Python Log Monitor
Monitors server logs and sends them to SIEM backend via API
Future feature for automatic log ingestion
"""
import os
import time
import requests
import json
from datetime import datetime, UTC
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
        self.request_timeout = int(os.getenv("AGENT_REQUEST_TIMEOUT", "30"))
        # Default false so dashboard gets immediate data from existing logs.
        self.start_at_end = os.getenv("AGENT_START_AT_END", "false").lower() == "true"
        self.log_paths = log_paths or self._load_default_log_paths()
        self.file_offsets = {}
        self.session = requests.Session()

    def _load_default_log_paths(self) -> List[str]:
        """Load log paths from env or sensible OS defaults."""
        env_paths = os.getenv("LOG_PATHS", "").strip()
        if env_paths:
            return [path.strip() for path in env_paths.split(",") if path.strip()]

        # Include both Linux and macOS common paths.
        return [
            "/var/log/auth.log",
            "/var/log/syslog",
            "/var/log/apache2/access.log",
            "/var/log/nginx/access.log",
            "/var/log/system.log",
            "/var/log/install.log",
        ]
    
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
        found_any_file = False
        
        for log_path in self.log_paths:
            if not os.path.exists(log_path):
                continue
            found_any_file = True
            
            try:
                logs = self._read_new_logs(log_path)
                all_logs.extend(logs)
            except Exception as e:
                logger.error(f"Error reading {log_path}: {e}")
        
        if not found_any_file:
            logger.warning(
                "No configured log files found. Set LOG_PATHS env with valid files, e.g. "
                "LOG_PATHS=/var/log/system.log"
            )
        else:
            logger.info(f"Collected {len(all_logs)} new logs in this cycle")

        if all_logs:
            self._send_logs_to_backend(all_logs)
        elif found_any_file:
            logger.info("No new lines detected yet; waiting for next poll")
    
    def _read_new_logs(self, log_path: str) -> List[Dict]:
        """Read new log entries from file"""
        logs = []
        
        try:
            file_size = os.path.getsize(log_path)
            if log_path not in self.file_offsets and self.start_at_end:
                # Avoid huge first-send payloads from historical logs.
                self.file_offsets[log_path] = file_size
                return []

            last_offset = self.file_offsets.get(log_path, 0)
            
            if last_offset > file_size:
                # File was rotated
                last_offset = 0
            
            with open(log_path, 'r', encoding='utf-8', errors='ignore') as f:
                f.seek(last_offset)
                while True:
                    line = f.readline()
                    if not line:
                        break
                    line = line.strip()
                    if line:
                        log = self._parse_log_line(line, log_path)
                        if log:
                            logs.append(log)
                            if len(logs) >= self.batch_size:
                                break
                
                self.file_offsets[log_path] = f.tell()
        
        except Exception as e:
            logger.error(f"Error reading logs from {log_path}: {e}")
        
        return logs
    
    def _parse_log_line(self, line: str, log_path: str) -> Dict:
        """Parse a log line into structured format"""
        # Simple syslog parsing
        parts = line.split()
        
        parsed = {
            'timestamp': datetime.now(UTC).isoformat(),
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
            for i in range(0, len(logs), self.batch_size):
                batch = logs[i:i + self.batch_size]
                payload = {
                    'logs': batch,
                    'source': 'python-log-agent'
                }

                response = self.session.post(
                    f"{self.backend_url}/ingest-agent",
                    json=payload,
                    timeout=self.request_timeout
                )

                if response.status_code == 200:
                    result = response.json()
                    logger.info(
                        f"Sent {len(batch)} logs, "
                        f"generated {result.get('alerts_generated', 0)} alerts"
                    )
                else:
                    logger.error(
                        f"Backend error: {response.status_code} for batch size {len(batch)} "
                        f"detail={response.text[:200]}"
                    )
        
        except requests.exceptions.RequestException as e:
            logger.error(f"Failed to send logs to backend: {e}")
        except Exception as e:
            logger.error(f"Error sending logs: {e}")
    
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
