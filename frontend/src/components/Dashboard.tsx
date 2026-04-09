'use client';

import React, { useEffect, useState } from 'react';
import { BarChartComponent, LineChartComponent } from './Charts';
import { siemClient } from '@/lib/api-client';
import { DashboardStats } from '@/lib/types';
import { AlertCircle, Shield, TrendingUp } from 'lucide-react';

export const Dashboard: React.FC = () => {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const fetchStats = async () => {
      try {
        const response = await siemClient.getDashboardStats();
        setStats(response.data);
      } catch (err) {
        setError('Failed to load dashboard stats');
      } finally {
        setLoading(false);
      }
    };

    fetchStats();
    const interval = setInterval(fetchStats, 30000); // Refresh every 30 seconds

    return () => clearInterval(interval);
  }, []);

  if (loading) {
    return (
      <div className="flex items-center justify-center h-96">
        <div className="text-xl text-slate-400">Loading dashboard...</div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="bg-red-500/10 border border-red-500/40 text-red-300 px-4 py-3 rounded-lg">
        {error}
      </div>
    );
  }

  if (!stats) {
    return <div className="text-slate-400">No data available</div>;
  }

  return (
    <div className="space-y-6">
      {/* Overview Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="glass-card stat-card-cyan p-6">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-slate-400 text-sm">Total Logs</p>
              <p className="text-3xl font-bold text-cyan-300">{stats.total_logs}</p>
            </div>
            <Shield className="w-12 h-12 text-cyan-500/40" />
          </div>
        </div>

        <div className="glass-card stat-card-red p-6">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-slate-400 text-sm">Total Alerts</p>
              <p className="text-3xl font-bold text-red-300">{stats.total_alerts}</p>
            </div>
            <AlertCircle className="w-12 h-12 text-red-500/40" />
          </div>
        </div>

        <div className="glass-card stat-card-amber p-6">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-slate-400 text-sm">Critical Alerts</p>
              <p className="text-3xl font-bold text-amber-300">{stats.critical_alerts}</p>
            </div>
            <TrendingUp className="w-12 h-12 text-amber-500/40" />
          </div>
        </div>

        <div className="glass-card stat-card-emerald p-6">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-slate-400 text-sm">High Alerts</p>
              <p className="text-3xl font-bold text-emerald-300">{stats.high_alerts}</p>
            </div>
            <AlertCircle className="w-12 h-12 text-emerald-500/40" />
          </div>
        </div>
      </div>

      {/* Charts Section */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Attack Types */}
        <div className="glass-card p-6">
          <BarChartComponent
            data={stats.top_attack_types}
            title="Top Attack Types"
          />
        </div>

        {/* Alerts by Hour */}
        <div className="glass-card p-6">
          <LineChartComponent
            data={stats.alerts_by_hour}
            title="Alerts Timeline"
          />
        </div>

        {/* Top Attackers */}
        <div className="glass-card p-6 lg:col-span-2">
          <h3 className="text-lg font-semibold text-slate-100 mb-4">Top Attacker IPs</h3>
          <div className="overflow-x-auto">
            <table className="siem-table">
              <thead>
                <tr>
                  <th className="px-4 py-2 text-left">IP Address</th>
                  <th className="px-4 py-2 text-right">Alert Count</th>
                  <th className="px-4 py-2 text-right">Risk Level</th>
                </tr>
              </thead>
              <tbody>
                {stats.top_attacker_ips.map((attacker: { ip: string; count: number }, idx: number) => (
                  <tr key={idx}>
                    <td className="px-4 py-2 font-mono text-cyan-300">{attacker.ip}</td>
                    <td className="px-4 py-2 text-right font-bold text-slate-100">{attacker.count}</td>
                    <td className="px-4 py-2 text-right">
                      <span
                        className={`px-2 py-1 rounded text-white text-xs font-bold ${
                          attacker.count > 20
                            ? 'bg-red-600'
                            : attacker.count > 10
                            ? 'bg-orange-600'
                            : 'bg-yellow-600'
                        }`}
                      >
                        {attacker.count > 20 ? 'Critical' : attacker.count > 10 ? 'High' : 'Medium'}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
};
