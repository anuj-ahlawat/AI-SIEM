'use client';

import React, { useEffect, useState } from 'react';
import { BarChartComponent, LineChartComponent } from './Charts';
import { siemClient } from '@/lib/api-client';
import { DashboardStats } from '@/lib/types';
import { Shield, AlertCircle, TrendingUp, Activity, Loader, Server } from 'lucide-react';

export const Dashboard: React.FC = () => {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const fetchStats = async () => {
      try {
        const response = await siemClient.getDashboardStats();
        setStats(response.data);
        setError(null);
      } catch {
        setError('Failed to load dashboard stats. Make sure the backend is running on port 8000.');
      } finally {
        setLoading(false);
      }
    };

    fetchStats();
    const interval = setInterval(fetchStats, 30000);
    return () => clearInterval(interval);
  }, []);

  if (loading) {
    return (
      <div className="flex items-center justify-center py-32">
        <div className="text-center">
          <Loader className="w-10 h-10 animate-spin text-red-500 mx-auto mb-4" />
          <p className="text-slate-500">Loading dashboard data...</p>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="glass-card p-6 border-red-500/20">
        <div className="flex items-center gap-3 text-red-400">
          <AlertCircle className="w-5 h-5" />
          <span>{error}</span>
        </div>
      </div>
    );
  }

  if (!stats) {
    return (
      <div className="text-center py-20 text-slate-500">
        <Server className="w-12 h-12 mx-auto mb-3 text-slate-700" />
        <p>No data available. Upload log files to populate the dashboard.</p>
      </div>
    );
  }

  return (
    <div className="space-y-6 animate-fade-in">
      {/* Overview Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="glass-card stat-card-cyan p-5">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-slate-500 text-xs uppercase tracking-wider mb-1">Total Logs</p>
              <p className="text-3xl font-bold text-white">{stats.total_logs.toLocaleString()}</p>
            </div>
            <Shield className="w-10 h-10 text-cyan-500/30" />
          </div>
        </div>

        <div className="glass-card stat-card-red p-5">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-slate-500 text-xs uppercase tracking-wider mb-1">Total Alerts</p>
              <p className="text-3xl font-bold text-white">{stats.total_alerts.toLocaleString()}</p>
            </div>
            <AlertCircle className="w-10 h-10 text-red-500/30" />
          </div>
        </div>

        <div className="glass-card stat-card-amber p-5">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-slate-500 text-xs uppercase tracking-wider mb-1">Critical</p>
              <p className="text-3xl font-bold text-amber-400">{stats.critical_alerts}</p>
            </div>
            <TrendingUp className="w-10 h-10 text-amber-500/30" />
          </div>
        </div>

        <div className="glass-card stat-card-emerald p-5">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-slate-500 text-xs uppercase tracking-wider mb-1">High</p>
              <p className="text-3xl font-bold text-emerald-400">{stats.high_alerts}</p>
            </div>
            <Activity className="w-10 h-10 text-emerald-500/30" />
          </div>
        </div>
      </div>

      {/* Charts Section */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="glass-card p-6">
          <BarChartComponent
            data={stats.top_attack_types}
            title="Attack Type Distribution"
          />
        </div>

        <div className="glass-card p-6">
          <LineChartComponent
            data={stats.alerts_by_hour}
            title="Alert Timeline"
          />
        </div>
      </div>

      {/* Top Attackers */}
      <div className="glass-card p-6">
        <h3 className="text-lg font-semibold text-white mb-4">Top Attacker IPs</h3>
        {stats.top_attacker_ips.length === 0 ? (
          <div className="text-center py-8 text-slate-500">
            <p>No attacker data available</p>
          </div>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-slate-700/50">
            <table className="siem-table">
              <thead>
                <tr>
                  <th>IP Address</th>
                  <th className="text-right">Alert Count</th>
                  <th className="text-right">Risk Level</th>
                </tr>
              </thead>
              <tbody>
                {stats.top_attacker_ips.map((attacker: { ip: string; count: number }, idx: number) => (
                  <tr key={idx}>
                    <td className="font-mono text-cyan-400">{attacker.ip}</td>
                    <td className="text-right font-bold text-white">{attacker.count}</td>
                    <td className="text-right">
                      <span className={`px-2.5 py-1 rounded text-xs font-semibold ${
                        attacker.count > 20
                          ? 'severity-critical'
                          : attacker.count > 10
                          ? 'severity-high'
                          : attacker.count > 5
                          ? 'severity-medium'
                          : 'severity-low'
                      }`}>
                        {attacker.count > 20 ? 'Critical' : attacker.count > 10 ? 'High' : attacker.count > 5 ? 'Medium' : 'Low'}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
