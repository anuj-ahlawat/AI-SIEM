'use client';

import React, { useEffect, useState } from 'react';
import { siemClient } from '@/lib/api-client';
import { SecurityLog } from '@/lib/types';
import { Search, Loader } from 'lucide-react';
import { Navbar } from '@/components/Navbar';

export default function LogsPage() {
  const [logs, setLogs] = useState<SecurityLog[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');

  useEffect(() => {
    const fetchLogs = async () => {
      try {
        const response = await siemClient.getLogs(100);
        setLogs(response.data);
      } catch (err) {
        setError('Failed to load logs');
      } finally {
        setLoading(false);
      }
    };

    fetchLogs();
  }, []);

  const handleSearch = async () => {
    if (!searchQuery.trim()) {
      return;
    }

    setLoading(true);
    try {
      const response = await siemClient.searchLogs(searchQuery);
      setLogs(response.data.logs);
    } catch (err) {
      setError('Search failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-950 via-slate-900 to-slate-950">
      <Navbar />
      <main className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 pt-24 pb-8">
        <div className="glass-card p-6 mb-6">
          <h2 className="text-2xl font-bold text-slate-100 mb-4">Security Logs</h2>

          {/* Search Bar */}
          <div className="flex gap-2 mb-6">
            <input
              type="text"
              placeholder="Search logs (IP, username, request...)..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && handleSearch()}
              className="flex-1 px-4 py-2 bg-slate-900 border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
            <button
              onClick={handleSearch}
              disabled={loading}
              className="bg-blue-600 hover:bg-blue-700 disabled:bg-slate-600 text-white font-bold py-2 px-6 rounded-lg transition flex items-center gap-2"
            >
              {loading ? (
                <Loader className="w-4 h-4 animate-spin" />
              ) : (
                <Search className="w-4 h-4" />
              )}
              Search
            </button>
          </div>

          {error && (
            <div className="bg-red-500/10 border border-red-500/40 text-red-300 px-4 py-3 rounded mb-6">
              {error}
            </div>
          )}

          {/* Logs Table */}
          {loading ? (
            <div className="text-center py-8">
              <Loader className="w-8 h-8 animate-spin mx-auto text-blue-600" />
            </div>
          ) : logs.length === 0 ? (
            <div className="text-center py-8 text-slate-400">
              <p>No logs found</p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="siem-table">
                <thead>
                  <tr>
                    <th className="px-4 py-2 text-left">Timestamp</th>
                    <th className="px-4 py-2 text-left">Source IP</th>
                    <th className="px-4 py-2 text-left">Destination IP</th>
                    <th className="px-4 py-2 text-left">Username</th>
                    <th className="px-4 py-2 text-left">Event Type</th>
                    <th className="px-4 py-2 text-left">Port</th>
                    <th className="px-4 py-2 text-left">Status</th>
                    <th className="px-4 py-2 text-left">Request</th>
                  </tr>
                </thead>
                <tbody>
                  {logs.map((log, idx) => (
                    <tr key={idx}>
                      <td className="px-4 py-2 text-xs text-slate-400">
                        {new Date(log.timestamp).toLocaleString()}
                      </td>
                      <td className="px-4 py-2 font-mono text-cyan-300">{log.source_ip}</td>
                      <td className="px-4 py-2 font-mono text-slate-400">
                        {log.destination_ip || '-'}
                      </td>
                      <td className="px-4 py-2">{log.username || '-'}</td>
                      <td className="px-4 py-2">
                        <span className="bg-blue-500/15 text-blue-300 px-2 py-1 rounded text-xs">
                          {log.event_type || '-'}
                        </span>
                      </td>
                      <td className="px-4 py-2">{log.port || '-'}</td>
                      <td className="px-4 py-2">
                        <span
                          className={`px-2 py-1 rounded text-xs font-medium ${
                            log.status?.toLowerCase().includes('success')
                              ? 'bg-green-500/15 text-green-300'
                              : 'bg-red-500/15 text-red-300'
                          }`}
                        >
                          {log.status || '-'}
                        </span>
                      </td>
                      <td className="px-4 py-2 text-slate-400 truncate max-w-xs">
                        {log.request ? log.request.substring(0, 50) : '-'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </main>
    </div>
  );
}
