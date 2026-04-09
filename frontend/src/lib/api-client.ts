import axios, { AxiosInstance } from 'axios';

const API_BASE_URL = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000/api';

class SIEMClient {
  private api: AxiosInstance;

  constructor() {
    this.api = axios.create({
      baseURL: API_BASE_URL,
      headers: {
        'Content-Type': 'application/json',
      },
    });
  }

  // Upload logs
  async uploadLogs(
    fileContent: string,
    fileFormat: 'csv' | 'json' | 'txt',
    fileName: string
  ) {
    return this.api.post('/upload-logs', {
      file_content: fileContent,
      file_format: fileFormat,
      file_name: fileName,
    });
  }

  // Get alerts
  async getAlerts(
    limit?: number,
    offset?: number,
    severity?: string,
    attackType?: string,
    sourceIp?: string
  ) {
    return this.api.get('/alerts', {
      params: {
        limit,
        offset,
        severity,
        attack_type: attackType,
        source_ip: sourceIp,
      },
    });
  }

  // Get logs
  async getLogs(
    limit?: number,
    offset?: number,
    sourceIp?: string,
    username?: string
  ) {
    return this.api.get('/logs', {
      params: {
        limit,
        offset,
        source_ip: sourceIp,
        username,
      },
    });
  }

  // Get dashboard stats
  async getDashboardStats() {
    return this.api.get('/dashboard/stats');
  }

  // Get recent alerts
  async getRecentAlerts(hours?: number) {
    return this.api.get('/recent-alerts', {
      params: { hours },
    });
  }

  // Get critical alerts
  async getCriticalAlerts() {
    return this.api.get('/alerts/critical');
  }

  // Search logs
  async searchLogs(query: string) {
    return this.api.get('/search', {
      params: { q: query },
    });
  }

  // Health check
  async healthCheck() {
    return this.api.get('/health');
  }

  // AI SOC explanation for an alert
  async explainAlert(alert: {
    attack_type: string;
    severity_level: string;
    source_ip: string;
    description: string;
    recommended_action: string;
  }) {
    return this.api.post('/soc-assistant/explain-alert', alert);
  }
}

export const siemClient = new SIEMClient();
