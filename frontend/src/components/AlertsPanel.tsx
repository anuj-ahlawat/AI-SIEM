'use client';

import React, { useEffect, useState } from 'react';
import { siemClient } from '@/lib/api-client';
import { RecentAlert } from '@/lib/types';
import { AlertCard } from './AlertCard';
import { Loader } from 'lucide-react';

export const AlertsPanel: React.FC = () => {
  const [alerts, setAlerts] = useState<RecentAlert[]>([]);
  const [allAlerts, setAllAlerts] = useState<RecentAlert[]>([]);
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
        const fetchedAlerts = response.data as RecentAlert[];
        setAllAlerts(fetchedAlerts);
        setAlerts(fetchedAlerts);
      } catch (err) {
        setError('Failed to load alerts');
      } finally {
        setLoading(false);
      }
    };

    fetchAlerts();
    const interval = setInterval(fetchAlerts, 10000); // Refresh every 10 seconds

    return () => clearInterval(interval);
  }, [filter]);

  useEffect(() => {
    if (filter === 'high') {
      setAlerts(allAlerts.filter((a) => a.severity_level === 'High'));
    } else if (filter === 'all') {
      setAlerts(allAlerts);
    }
  }, [filter, allAlerts]);

  if (loading) {
    return (
      <div className="flex items-center justify-center py-12">
        <Loader className="w-8 h-8 animate-spin text-blue-600" />
      </div>
    );
  }

  return (
    <div className="glass-card p-6">
      <div className="flex justify-between items-center mb-6">
        <h2 className="text-2xl font-bold text-slate-100">Security Alerts</h2>
        <div className="flex gap-2">
          <button
            onClick={() => setFilter('all')}
            className={`px-4 py-2 rounded font-medium transition ${
              filter === 'all'
                ? 'bg-blue-600 text-white'
                : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
            }`}
          >
            All
          </button>
          <button
            onClick={() => setFilter('critical')}
            className={`px-4 py-2 rounded font-medium transition ${
              filter === 'critical'
                ? 'bg-red-600 text-white'
                : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
            }`}
          >
            Critical Only
          </button>
          <button
            onClick={() => setFilter('high')}
            className={`px-4 py-2 rounded font-medium transition ${
              filter === 'high'
                ? 'bg-orange-600 text-white'
                : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
            }`}
          >
            High Priority
          </button>
        </div>
      </div>

      {error && (
        <div className="bg-red-500/10 border border-red-500/30 text-red-300 px-4 py-3 rounded mb-4">
          {error}
        </div>
      )}

      {alerts.length === 0 ? (
        <div className="text-center py-12 text-slate-400">
          <p>No alerts found</p>
        </div>
      ) : (
        <div className="space-y-4">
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
