"""
Log Parser
Handles parsing of logs in multiple formats
"""
import csv
import json
from datetime import datetime
from typing import List, Optional, Union
from io import StringIO
from .core import SecurityLog


class LogParser:
    """Parse security logs in multiple formats"""
    
    @staticmethod
    def parse_csv(content: str) -> List[SecurityLog]:
        """Parse CSV formatted logs"""
        logs = []
        try:
            reader = csv.DictReader(StringIO(content))
            for row in reader:
                log = LogParser._dict_to_log(row)
                if log:
                    logs.append(log)
        except Exception as e:
            print(f"Error parsing CSV: {e}")
        
        return logs
    
    @staticmethod
    def parse_json(content: str) -> List[SecurityLog]:
        """Parse JSON formatted logs (supports JSON array and NDJSON)"""
        logs = []
        try:
            data = json.loads(content)
            
            # Handle both single object and array of objects
            if isinstance(data, list):
                items = data
            else:
                items = [data]
            
            for item in items:
                log = LogParser._dict_to_log(item)
                if log:
                    logs.append(log)
        except json.JSONDecodeError:
            # Try newline-delimited JSON (NDJSON)
            for line in content.strip().split('\n'):
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                    log = LogParser._dict_to_log(item)
                    if log:
                        logs.append(log)
                except json.JSONDecodeError:
                    continue
        except Exception as e:
            print(f"Error parsing JSON: {e}")
        
        return logs
    
    @staticmethod
    def parse_text(content: str) -> List[SecurityLog]:
        """Parse unstructured text logs"""
        logs = []
        try:
            for line in content.strip().split('\n'):
                if line.strip():
                    log = LogParser._parse_text_line(line)
                    if log:
                        logs.append(log)
        except Exception as e:
            print(f"Error parsing text: {e}")
        
        return logs
    
    @staticmethod
    def _dict_to_log(data: dict) -> Optional[SecurityLog]:
        """Convert dictionary to SecurityLog"""
        try:
            # Parse timestamp
            timestamp = LogParser._parse_timestamp(data.get('timestamp'))
            if not timestamp:
                return None
            
            # Extract fields
            return SecurityLog(
                timestamp=timestamp,
                source_ip=data.get('source_ip') or data.get('src_ip') or data.get('client_ip') or '',
                destination_ip=data.get('destination_ip') or data.get('dst_ip') or data.get('server_ip'),
                username=data.get('username') or data.get('user') or data.get('account'),
                event_type=data.get('event_type') or data.get('event') or data.get('type'),
                port=LogParser._parse_int(data.get('port') or data.get('dport')),
                status=data.get('status') or data.get('result'),
                request=data.get('request') or data.get('uri') or data.get('url'),
                response_code=LogParser._parse_int(data.get('response_code') or data.get('status_code')),
                user_agent=data.get('user_agent') or data.get('ua'),
                method=data.get('method') or data.get('http_method'),
                action=data.get('action'),
                raw_log=json.dumps(data)
            )
        except Exception:
            return None
    
    @staticmethod
    def _parse_text_line(line: str) -> Optional[SecurityLog]:
        """Parse a single text log line"""
        try:
            # Try common syslog format: timestamp source_ip event_type status
            parts = line.split()
            if len(parts) < 4:
                return None
            
            # Try to find timestamp
            timestamp = LogParser._parse_timestamp(line[:30])
            if not timestamp:
                timestamp = datetime.utcnow()
            
            # Extract IP addresses
            source_ip = ''
            for part in parts:
                if LogParser._is_ip_address(part):
                    source_ip = part
                    break
            
            if not source_ip:
                return None
            
            return SecurityLog(
                timestamp=timestamp,
                source_ip=source_ip,
                event_type=' '.join(parts[1:4]),
                raw_log=line
            )
        except Exception:
            return None
    
    @staticmethod
    def _parse_timestamp(ts_str: Optional[str]) -> Optional[datetime]:
        """Parse timestamp from various formats"""
        if not ts_str:
            return None
        
        # Try common formats
        formats = [
            '%Y-%m-%d %H:%M:%S',
            '%Y-%m-%dT%H:%M:%S',
            '%Y-%m-%dT%H:%M:%SZ',
            '%d/%b/%Y:%H:%M:%S %z',
            '%d-%m-%Y %H:%M:%S',
            '%Y/%m/%d %H:%M:%S',
        ]
        
        for fmt in formats:
            try:
                return datetime.strptime(ts_str.split(',')[0].split('+')[0].strip(), fmt)
            except ValueError:
                continue
        
        return None
    
    @staticmethod
    def _parse_int(value: Optional[Union[str, int]]) -> Optional[int]:
        """Parse integer value"""
        try:
            if value is None:
                return None
            return int(value)
        except (ValueError, TypeError):
            return None
    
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
