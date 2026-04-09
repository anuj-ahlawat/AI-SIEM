"""
Log Agent - Lightweight Python Log Monitor

This agent monitors server log files, parses them, and sends structured logs
to a SIEM backend via an API.

Future feature:
- Automatic log ingestion improvements
"""

# =========================
# IMPORTS
# =========================

import os                      # For environment variables and file operations
import time                    # For polling intervals (sleep)
import requests                # For sending HTTP requests to backend
import json                    # For handling JSON data
from datetime import datetime, UTC  # For timestamp generation
from pathlib import Path       # (Not heavily used here, but useful for file paths)
from typing import List, Dict  # Type hints
import logging                 # Logging system


# =========================
# LOGGING CONFIGURATION
# =========================
logging.basicConfig(
    level=logging.INFO,  # Log level (INFO, DEBUG, ERROR)
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)

logger = logging.getLogger(__name__)


# =========================
# MAIN LOG AGENT CLASS
# =========================
class LogAgent:
    """Log monitoring and ingestion agent"""

    def __init__(
        self,
        backend_url: str = "http://localhost:8000/api",  # API endpoint
        log_paths: List[str] = None,                    # List of log files to monitor
        poll_interval: int = 5,                         # Time between checks (seconds)
        batch_size: int = 50                            # Number of logs per batch
    ):
        # Store configuration
        self.backend_url = backend_url
        self.poll_interval = poll_interval
        self.batch_size = batch_size

        # Request timeout (from env or default 30s)
        self.request_timeout = int(os.getenv("AGENT_REQUEST_TIMEOUT", "30"))

        # If true, start reading logs from the end (ignore old logs)
        self.start_at_end = os.getenv("AGENT_START_AT_END", "false").lower() == "true"

        # Load log file paths (either from env or defaults)
        self.log_paths = log_paths or self._load_default_log_paths()

        # Track last read position (file offsets)
        self.file_offsets = {}

        # Reusable HTTP session (performance optimization)
        self.session = requests.Session()


    # =========================
    # LOAD DEFAULT LOG PATHS
    # =========================
    def _load_default_log_paths(self) -> List[str]:
        """Load log paths from environment or OS defaults"""

        env_paths = os.getenv("LOG_PATHS", "").strip()

        # If user provided custom paths
        if env_paths:
            return [path.strip() for path in env_paths.split(",") if path.strip()]

        # Default common Linux/macOS logs
        return [
            "/var/log/auth.log",
            "/var/log/syslog",
            "/var/log/apache2/access.log",
            "/var/log/nginx/access.log",
            "/var/log/system.log",
            "/var/log/install.log",
        ]


    # =========================
    # START AGENT LOOP
    # =========================
    def start(self):
        """Start continuous log monitoring"""

        logger.info("Starting Log Agent")
        logger.info(f"Monitoring log files: {self.log_paths}")
        logger.info(f"Backend URL: {self.backend_url}")

        try:
            while True:
                self._collect_and_send_logs()   # Main work
                time.sleep(self.poll_interval)  # Wait before next cycle

        except KeyboardInterrupt:
            logger.info("Log Agent stopped")

        except Exception as e:
            logger.error(f"Error in log agent: {e}")


    # =========================
    # COLLECT LOGS
    # =========================
    def _collect_and_send_logs(self):
        """Read logs from files and send to backend"""

        all_logs = []
        found_any_file = False

        for log_path in self.log_paths:
            # Skip if file does not exist
            if not os.path.exists(log_path):
                continue

            found_any_file = True

            try:
                logs = self._read_new_logs(log_path)
                all_logs.extend(logs)

            except Exception as e:
                logger.error(f"Error reading {log_path}: {e}")

        # No files found
        if not found_any_file:
            logger.warning(
                "No configured log files found. Set LOG_PATHS env."
            )

        else:
            logger.info(f"Collected {len(all_logs)} new logs in this cycle")

        # Send logs if any
        if all_logs:
            self._send_logs_to_backend(all_logs)
        elif found_any_file:
            logger.info("No new lines detected yet")


    # =========================
    # READ NEW LOGS FROM FILE
    # =========================
    def _read_new_logs(self, log_path: str) -> List[Dict]:
        """Read only new log lines from file"""

        logs = []

        try:
            file_size = os.path.getsize(log_path)

            # If first time and configured to skip old logs
            if log_path not in self.file_offsets and self.start_at_end:
                self.file_offsets[log_path] = file_size
                return []

            # Get last read position
            last_offset = self.file_offsets.get(log_path, 0)

            # If file rotated (smaller than before)
            if last_offset > file_size:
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

                            # Stop at batch limit
                            if len(logs) >= self.batch_size:
                                break

                # Save new offset
                self.file_offsets[log_path] = f.tell()

        except Exception as e:
            logger.error(f"Error reading logs from {log_path}: {e}")

        return logs


    # =========================
    # AUTH KEYWORDS
    # =========================
    _AUTH_KEYWORDS = (
        'sshd', 'ssh', 'pam', 'authentication',
        'password', 'login', 'auth', 'sudo', 'su:',
    )


    # =========================
    # PARSE LOG LINE
    # =========================
    def _parse_log_line(self, line: str, log_path: str) -> Dict:
        """Convert raw log line into structured data"""

        parts = line.split()

        parsed = {
            'timestamp': datetime.now(UTC).isoformat(),
            'source_file': log_path,
            'raw_log': line,
        }

        # Extract IP address
        for part in parts:
            if self._is_ip_address(part):
                parsed['source_ip'] = part
                break

        if not parsed.get('source_ip'):
            parsed['source_ip'] = 'unknown'

        # Determine event type
        line_lower = line.lower()
        is_auth_line = any(kw in line_lower for kw in self._AUTH_KEYWORDS)

        if is_auth_line and ('failed' in line_lower):
            parsed['event_type'] = 'failed_login'
            parsed['status'] = 'failed'

        elif is_auth_line and ('accepted' in line_lower or 'success' in line_lower):
            parsed['event_type'] = 'successful_login'
            parsed['status'] = 'success'

        elif is_auth_line and 'invalid' in line_lower:
            parsed['event_type'] = 'invalid_request'
            parsed['status'] = 'failed'

        else:
            parsed['event_type'] = 'system_event'

        return parsed


    # =========================
    # SEND LOGS TO BACKEND
    # =========================
    def _send_logs_to_backend(self, logs: List[Dict]):
        """Send logs in batches to SIEM backend"""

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
                        f"Sent {len(batch)} logs, alerts: {result.get('alerts_generated', 0)}"
                    )
                else:
                    logger.error(
                        f"Backend error {response.status_code}: {response.text[:200]}"
                    )

        except requests.exceptions.RequestException as e:
            logger.error(f"Request failed: {e}")

        except Exception as e:
            logger.error(f"Unexpected error: {e}")


    # =========================
    # IP ADDRESS VALIDATION
    # =========================
    @staticmethod
    def _is_ip_address(text: str) -> bool:
        """Check if string is a valid IPv4 address"""

        parts = text.split('.')

        if len(parts) != 4:
            return False

        try:
            return all(0 <= int(part) <= 255 for part in parts)
        except ValueError:
            return False


# =========================
# ENTRY POINT
# =========================
def main():
    """Program entry point"""

    backend_url = os.getenv("SIEM_BACKEND_URL", "http://localhost:8000/api")

    agent = LogAgent(
        backend_url=backend_url,
        poll_interval=int(os.getenv("POLL_INTERVAL", "5")),
        batch_size=int(os.getenv("BATCH_SIZE", "50"))
    )

    agent.start()


# Run script
if __name__ == "__main__":
    main()

