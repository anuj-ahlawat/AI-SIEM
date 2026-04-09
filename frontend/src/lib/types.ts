// Types for SIEM platform

export interface SecurityLog {
  timestamp: string;
  source_ip: string;
  destination_ip?: string;
  username?: string;
  event_type?: string;
  port?: number;
  status?: string;
  request?: string;
  response_code?: number;
  user_agent?: string;
  method?: string;
  action?: string;
  raw_log?: string;
}

export interface SecurityAlert {
  alert_id: string;
  attack_type: string;
  severity_level: string;
  source_ip: string;
  destination_ip?: string;
  timestamp: string;
  description: string;
  recommended_action: string;
  affected_username?: string;
  detection_engine: string;
  confidence_score: number;
}

export interface RecentAlert {
  id?: number;
  alert_id: string;
  attack_type: string;
  severity_level: string;
  source_ip: string;
  timestamp: string;
  description: string;
}

export interface DashboardStats {
  total_logs: number;
  total_alerts: number;
  critical_alerts: number;
  high_alerts: number;
  medium_alerts: number;
  low_alerts: number;
  top_attack_types: Array<{ type: string; count: number }>;
  top_attacker_ips: Array<{ ip: string; count: number }>;
  alerts_by_hour: Array<{ hour: number; count: number }>;
}

export interface AnalysisResult {
  logs_processed: number;
  alerts_generated: number;
  alerts: SecurityAlert[];
  statistics: {
    total_alerts: number;
    by_severity: Record<string, number>;
    by_attack_type: Record<string, number>;
    critical_alerts: number;
    high_alerts: number;
  };
}

export interface SOCExplanation {
  summary: string;
  likely_cause: string;
  mitigation_steps: string[];
  containment_priority: string;
}

export type SeverityLevel = 'Low' | 'Medium' | 'High' | 'Critical';
export type AttackType =
  | 'Brute Force'
  | 'SQL Injection'
  | 'Cross-Site Scripting'
  | 'Port Scanning'
  | 'Privilege Escalation'
  | 'Command Injection'
  | 'Directory Traversal'
  | 'DDoS Attempt'
  | 'Suspicious Traffic Spike'
  | 'Suspicious Process Execution'
  | string;
