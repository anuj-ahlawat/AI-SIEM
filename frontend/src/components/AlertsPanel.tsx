'use client';

import React, { useEffect, useState } from 'react';
import { siemClient } from '@/lib/api-client';
import { RecentAlert } from '@/lib/types';
import { AlertCard } from './AlertCard';
import { Loader, AlertCircle, Shield } from 'lucide-react';

export const AlertsPanel: React.FC = () => {
  const [alerts, setAlerts] = useState<RecentAlert[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<'all' | 'critical' | 'high'>('all');

  useEffect(() => {
    const fetchAlerts = async () => {
      try {
        let response;
        if (filter === 'critical') {
          response = await siemClient.getCriticalAlerts();
        } else {
          response = await siemClient.getRecentAlerts(24);
        }
        setAlerts(response.data);
        setError(null);
      } catch {
        setError('Failed to load alerts');
      } finally {
        setLoading(false);
      }
    };

    fetchAlerts();
    const interval = setInterval(fetchAlerts, 10000);
    return () => clearInterval(interval);
  }, [filter]);

  const filters = [
    { key: 'all' as const, label: 'All Alerts', activeColor: 'bg-red-600 text-white' },
    { key: 'critical' as const, label: 'Critical', activeColor: 'bg-red-700 text-white' },
    { key: 'high' as const, label: 'High Priority', activeColor: 'bg-orange-600 text-white' },
  ];

  if (loading) {
    return (
      <div className="flex items-center justify-center py-16">
        <Loader className="w-8 h-8 animate-spin text-red-500" />
      </div>
    );
  }

  return (
    <div className="glass-card p-6">
      <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4 mb-6">
        <div className="flex items-center gap-2">
          <AlertCircle className="w-5 h-5 text-red-400" />
          <h2 className="text-lg font-bold text-white">Security Alerts</h2>
          <span className="bg-red-500/15 text-red-400 text-xs font-medium px-2 py-0.5 rounded-full border border-red-500/20">
            {alerts.length}
          </span>
        </div>
        <div className="flex gap-2">
          {filters.map((f) => (
            <button
              key={f.key}
              onClick={() => setFilter(f.key)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-all ${
                filter === f.key
                  ? f.activeColor
                  : 'bg-slate-800 text-slate-400 hover:text-slate-200 hover:bg-slate-700 border border-slate-700'
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>
      </div>

      {error && (
        <div className="bg-red-500/10 border border-red-500/20 text-red-400 px-4 py-3 rounded-lg mb-4 text-sm">
          {error}
        </div>
      )}

      {alerts.length === 0 ? (
        <div className="text-center py-16">
          <Shield className="w-12 h-12 text-slate-700 mx-auto mb-3" />
          <p className="text-slate-500">No alerts found. Upload log files to trigger threat detection.</p>
        </div>
      ) : (
        <div className="space-y-2">
          {alerts.map((alert) => (
            <AlertCard
              key={alert.alert_id}
              alertId={alert.alert_id}
              attackType={alert.attack_type}
              severity={alert.severity_level as any}
              sourceIp={alert.source_ip}
              description={alert.description}
              timestamp={alert.timestamp}
              recommendedAction="Investigate immediately"
              confidence={0.85}
            />
          ))}
        </div>
      )}
    </div>
  );
};
