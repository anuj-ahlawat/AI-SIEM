"""
Signature-Based Detection Engine
Detects known malicious patterns in log data
"""
import re
from typing import Optional, List
from .core import DetectionEngine, SecurityLog, SecurityAlert, AttackType, SeverityLevel


class SignatureBasedDetectionEngine(DetectionEngine):
    """Signature-based detection using known malicious patterns"""
    
    def __init__(self):
        self.signatures = self._load_signatures()
    
    def detect(self, log: SecurityLog) -> Optional[SecurityAlert]:
        """Detect threats using signatures"""
        # Check request field for malicious patterns
        if log.request:
            for attack_type, patterns, severity in self.signatures:
                for pattern in patterns:
                    if re.search(pattern, log.request, re.IGNORECASE):
                        return self._create_alert(
                            attack_type=attack_type,
                            source_ip=log.source_ip,
                            severity=severity,
                            pattern=pattern,
                            log=log
                        )
        
        # Check response code for suspicious patterns
        if log.response_code and log.response_code >= 400:
            if log.request and any(
                keyword in log.request.lower()
                for keyword in ['union', 'select', 'drop', 'insert', 'delete', 'exec', 'script']
            ):
                return self._create_alert(
                    attack_type=AttackType.SQL_INJECTION,
                    source_ip=log.source_ip,
                    severity=SeverityLevel.HIGH,
                    pattern="SQL Keywords Detected",
                    log=log
                )
        
        return None
    
    def _load_signatures(self) -> List[tuple]:
        """Load malicious signatures"""
        return [
            # SQL Injection patterns
            (
                AttackType.SQL_INJECTION,
                [
                    r"('\s*OR\s*'?1'?\s*=\s*'?1)",  # ' OR '1'='1
                    r"(\bUNION\b.*\bSELECT\b)",      # UNION SELECT
                    r"(;\s*DROP\b)",                  # ; DROP
                    r"(UNION.*SELECT)",
                    r"(OR\s+1\s*=\s*1)",
                    r"(EXEC\s*\()",
                    r"(EXECUTE\s*\()",
                    r"(--\s*$)",                       # SQL comment
                    r"(/\*.*\*/)",                     # Multi-line comment
                ],
                SeverityLevel.CRITICAL
            ),
            # XSS patterns
            (
                AttackType.XSS,
                [
                    r"(<script[^>]*>.*?</script>)",
                    r"(on\w+\s*=\s*[\"']?javascript:)",
                    r"(javascript:)",
                    r"(<iframe[^>]*>)",
                    r"(<object[^>]*>)",
                    r"(<embed[^>]*>)",
                    r"(<img[^>]*\s+on\w+\s*=)",
                ],
                SeverityLevel.HIGH
            ),
            # Command Injection patterns
            (
                AttackType.COMMAND_INJECTION,
                [
                    r"(;\s*cat\s+/etc/passwd)",
                    r"(;\s*rm\s+-rf)",
                    r"(\|\s*nc\s+)",
                    r"(&&\s*whoami)",
                    r"(;\s*bash)",
                    r"(\|\s*bash)",
                    r"(`.*`)",
                    r"(\$\(.*\))",
                ],
                SeverityLevel.CRITICAL
            ),
            # Directory Traversal patterns
            (
                AttackType.DIRECTORY_TRAVERSAL,
                [
                    r"(\.\./\.\./)",
                    r"(\.\.%2f)",
                    r"(%2e%2e/)",
                    r"(\.\.\\\.\.\\)",
                    r"(/etc/passwd)",
                    r"(/etc/shadow)",
                    r"(windows/system32)",
                ],
                SeverityLevel.HIGH
            ),
            # Path Traversal
            (
                AttackType.DIRECTORY_TRAVERSAL,
                [
                    r"(\.\.[\\/])+",
                    r"(%252e%252e)",
                ],
                SeverityLevel.MEDIUM
            ),
        ]
    
    def _create_alert(
        self,
        attack_type: AttackType,
        source_ip: str,
        severity: SeverityLevel,
        pattern: str,
        log: SecurityLog
    ) -> SecurityAlert:
        """Create a security alert"""
        descriptions = {
            AttackType.SQL_INJECTION: "SQL injection attempt detected in request",
            AttackType.XSS: "Cross-site scripting (XSS) attempt detected",
            AttackType.COMMAND_INJECTION: "Command injection attempt detected",
            AttackType.DIRECTORY_TRAVERSAL: "Directory traversal attempt detected",
        }
        
        recommendations = {
            AttackType.SQL_INJECTION: "Enable WAF, use parameterized queries, sanitize inputs",
            AttackType.XSS: "Enable CSP headers, sanitize outputs, use templating engines",
            AttackType.COMMAND_INJECTION: "Avoid shell execution, use safe APIs, validate inputs",
            AttackType.DIRECTORY_TRAVERSAL: "Validate file paths, use whitelisting, restrict file access",
        }
        
        return SecurityAlert(
            alert_id=f"{attack_type.value}_{source_ip}_{log.timestamp.timestamp()}",
            attack_type=attack_type,
            severity_level=severity,
            source_ip=source_ip,
            destination_ip=log.destination_ip,
            timestamp=log.timestamp,
            description=descriptions.get(attack_type, f"Malicious signature detected: {pattern}"),
            recommended_action=recommendations.get(attack_type, "Investigate and block source"),
            detection_engine="Signature-Based Detection",
            confidence_score=0.95
        )
    
    def get_name(self) -> str:
        return "Signature-Based Detection Engine"
