'use client';

import React, { useEffect, useState } from 'react';
import { siemClient } from '@/lib/api-client';
import { SecurityLog } from '@/lib/types';
import { Search, Loader, FileText, RefreshCw } from 'lucide-react';

export default function LogsPage() {
  const [logs, setLogs] = useState<SecurityLog[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');

  const fetchLogs = async () => {
    setLoading(true);
    try {
      const response = await siemClient.getLogs(100);
      setLogs(response.data);
      setError(null);
    } catch {
      setError('Failed to load logs');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchLogs();
  }, []);

  const handleSearch = async () => {
    if (!searchQuery.trim()) {
      fetchLogs();
      return;
    }

    setLoading(true);
    try {
      const response = await siemClient.searchLogs(searchQuery);
      setLogs(response.data.logs);
      setError(null);
    } catch {
      setError('Search failed');
    } finally {
      setLoading(false);
    }
  };

  const getStatusBadge = (status?: string) => {
    if (!status) return <span className="text-slate-600">—</span>;
    const isSuccess = status.toLowerCase().includes('success') || status === '200';
    return (
      <span className={`px-2 py-0.5 rounded text-xs font-medium ${
        isSuccess
          ? 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/20'
          : 'bg-red-500/15 text-red-400 border border-red-500/20'
      }`}>
        {status}
      </span>
    );
  };

  return (
    <div className="min-h-screen">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        <div className="mb-6 flex items-center justify-between">
          <div>
            <h1 className="text-2xl font-bold text-white">Log Explorer</h1>
            <p className="text-sm text-slate-500 mt-1">Search, filter, and analyze security logs</p>
          </div>
          <button
            onClick={fetchLogs}
            disabled={loading}
            className="flex items-center gap-2 px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg border border-slate-700 text-sm transition-colors disabled:opacity-50"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>

        <div className="glass-card p-6">
          {/* Search Bar */}
          <div className="flex gap-3 mb-6">
            <div className="flex-1 relative">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
              <input
                type="text"
                placeholder="Search logs (IP, username, request, event type...)"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && handleSearch()}
                className="w-full pl-10 pr-4 py-2.5 bg-slate-800/50 border border-slate-700 rounded-lg text-slate-200 placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-red-500/30 focus:border-red-500/50 text-sm transition-all"
              />
            </div>
            <button
              onClick={handleSearch}
              disabled={loading}
              className="bg-red-600 hover:bg-red-500 disabled:bg-slate-700 text-white font-medium py-2.5 px-6 rounded-lg transition-colors flex items-center gap-2 text-sm"
            >
              {loading ? <Loader className="w-4 h-4 animate-spin" /> : <Search className="w-4 h-4" />}
              Search
            </button>
          </div>

          {error && (
            <div className="bg-red-500/10 border border-red-500/20 text-red-400 px-4 py-3 rounded-lg mb-6 text-sm">
              {error}
            </div>
          )}

          {/* Logs count */}
          <div className="flex items-center gap-2 mb-4 text-sm text-slate-500">
            <FileText className="w-4 h-4" />
            <span>{logs.length} logs found</span>
          </div>

          {/* Logs Table */}
          {loading ? (
            <div className="text-center py-16">
              <Loader className="w-8 h-8 animate-spin mx-auto text-red-500 mb-3" />
              <p className="text-slate-500 text-sm">Loading logs...</p>
            </div>
          ) : logs.length === 0 ? (
            <div className="text-center py-16">
              <FileText className="w-12 h-12 text-slate-700 mx-auto mb-3" />
              <p className="text-slate-500">No logs found. Upload log files to get started.</p>
            </div>
          ) : (
            <div className="overflow-x-auto rounded-lg border border-slate-700/50">
              <table className="siem-table">
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Source IP</th>
                    <th>Dest IP</th>
                    <th>User</th>
                    <th>Event</th>
                    <th>Port</th>
                    <th>Status</th>
                    <th>Request</th>
                  </tr>
                </thead>
                <tbody>
                  {logs.map((log, idx) => (
                    <tr key={idx}>
                      <td className="text-xs text-slate-500 whitespace-nowrap font-mono">
                        {new Date(log.timestamp).toLocaleString()}
                      </td>
                      <td className="font-mono text-cyan-400 text-xs">{log.source_ip}</td>
                      <td className="font-mono text-slate-500 text-xs">{log.destination_ip || '—'}</td>
                      <td className="text-slate-300 text-sm">{log.username || '—'}</td>
                      <td>
                        {log.event_type ? (
                          <span className="bg-slate-700/50 text-slate-300 px-2 py-0.5 rounded text-xs border border-slate-600/50">
                            {log.event_type}
                          </span>
                        ) : '—'}
                      </td>
                      <td className="text-slate-400 font-mono text-xs">{log.port || '—'}</td>
                      <td>{getStatusBadge(log.status)}</td>
                      <td className="text-slate-400 text-xs max-w-[200px] truncate">
                        {log.request ? log.request.substring(0, 60) : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
