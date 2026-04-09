"""
Threat Intelligence Check Engine
Checks logs against known malicious sources
"""
from datetime import datetime
from typing import Optional, Set
from .core import DetectionEngine, SecurityLog, SecurityAlert, AttackType, SeverityLevel


class ThreatIntelligenceEngine(DetectionEngine):
    """Threat intelligence-based detection"""
    
    def __init__(self):
        self.malicious_ips = self._load_malicious_ips()
        self.malicious_domains = self._load_malicious_domains()
        self.suspicious_user_agents = self._load_suspicious_user_agents()
    
    def detect(self, log: SecurityLog) -> Optional[SecurityAlert]:
        """Check log against threat intelligence"""
        
        # Check source IP
        if log.source_ip in self.malicious_ips:
            return self._create_alert(
                attack_type=AttackType.SUSPICIOUS_TRAFFIC,
                source_ip=log.source_ip,
                severity=SeverityLevel.CRITICAL,
                reason=f"Source IP {log.source_ip} is in malicious IP list",
                recommendation="Block IP immediately and investigate all connections"
            )
        
        # Check destination domain if present
        if log.destination_ip in self.malicious_ips:
            return self._create_alert(
                attack_type=AttackType.SUSPICIOUS_TRAFFIC,
                source_ip=log.source_ip,
                severity=SeverityLevel.HIGH,
                reason=f"Destination {log.destination_ip} is known malicious",
                recommendation="Block destination and review outbound connections"
            )

        # Check request URI/domain indicators
        if log.request:
            request_lower = log.request.lower()
            if any(domain in request_lower for domain in self.malicious_domains):
                return self._create_alert(
                    attack_type=AttackType.SUSPICIOUS_TRAFFIC,
                    source_ip=log.source_ip,
                    severity=SeverityLevel.HIGH,
                    reason="Request references a known malicious domain indicator",
                    recommendation="Block IOC domain and inspect host/browser telemetry"
                )
        
        # Check user agent
        if log.user_agent and self._check_suspicious_user_agent(log.user_agent):
            return self._create_alert(
                attack_type=AttackType.SUSPICIOUS_TRAFFIC,
                source_ip=log.source_ip,
                severity=SeverityLevel.MEDIUM,
                reason=f"Suspicious user agent detected: {log.user_agent[:50]}",
                recommendation="Investigate source and consider blocking malicious bot"
            )
        
        return None
    
    def _load_malicious_ips(self) -> Set[str]:
        """Load known malicious IPs"""
        # In production, this would connect to threat intelligence APIs
        # AbuseIPDB, VirusTotal, AlienVault OTX, etc.
        return {
            "192.168.100.50",  # Example honeypot
            "10.0.0.100",      # Example C2 server
            "203.0.113.50",    # Example botnet C2
            "198.51.100.100",  # Example proxy
        }
    
    def _load_malicious_domains(self) -> Set[str]:
        """Load known malicious domains"""
        return {
            "evil.com",
            "malware.net",
            "botnet.info",
            "phishing-site.ru",
        }
    
    def _load_suspicious_user_agents(self) -> Set[str]:
        """Load suspicious user agents"""
        return {
            "sqlmap",
            "nikto",
            "nmap",
            "masscan",
            "metasploit",
            "shodan",
            "curl",
            "wget",
            "python-requests",
            "zgrab",
        }
    
    def _check_suspicious_user_agent(self, user_agent: str) -> bool:
        """Check if user agent is suspicious"""
        user_agent_lower = user_agent.lower()
        return any(
            suspicious in user_agent_lower
            for suspicious in self.suspicious_user_agents
        )
    
    def _create_alert(
        self,
        attack_type: AttackType,
        source_ip: str,
        severity: SeverityLevel,
        reason: str,
        recommendation: str
    ) -> SecurityAlert:
        """Create threat intelligence alert"""
        return SecurityAlert(
            alert_id=f"TI_{source_ip}_{datetime.utcnow().timestamp()}",
            attack_type=attack_type,
            severity_level=severity,
            source_ip=source_ip,
            description=reason,
            recommended_action=recommendation,
            detection_engine="Threat Intelligence",
            confidence_score=0.98
        )
    
    def add_malicious_ip(self, ip: str):
        """Add IP to malicious list"""
        self.malicious_ips.add(ip)
    
    def add_malicious_domain(self, domain: str):
        """Add domain to malicious list"""
        self.malicious_domains.add(domain)
    
    def get_name(self) -> str:
        return "Threat Intelligence Engine"
