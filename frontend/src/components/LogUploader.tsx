'use client';

import React, { useState } from 'react';
import { Upload, Loader, CheckCircle2, FileText, AlertCircle } from 'lucide-react';
import { siemClient } from '@/lib/api-client';
import { AnalysisResult } from '@/lib/types';
import { AlertCard } from './AlertCard';

export const LogUploader: React.FC = () => {
  const [file, setFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const selectedFile = e.target.files?.[0];
    if (selectedFile) {
      setFile(selectedFile);
      setError(null);
    }
  };

  const handleUpload = async () => {
    if (!file) {
      setError('Please select a file');
      return;
    }

    const validFormats = ['csv', 'json', 'txt'];
    const fileExt = file.name.split('.').pop()?.toLowerCase() || '';

    if (!validFormats.includes(fileExt)) {
      setError('Invalid file format. Supported formats: CSV, JSON, TXT');
      return;
    }

    setLoading(true);
    setError(null);

    try {
      const content = await file.text();
      const response = await siemClient.uploadLogs(content, fileExt as any, file.name);
      setResult(response.data);
      setFile(null);
      // Reset file input
      const input = document.getElementById('file-input') as HTMLInputElement;
      if (input) input.value = '';
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Failed to upload and analyze logs');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="w-full">
      <div className="glass-card p-6 mb-6">
        <div className="flex items-center gap-2 mb-6">
          <Upload className="w-5 h-5 text-red-400" />
          <h2 className="text-lg font-bold text-white">Upload Security Logs</h2>
        </div>

        <div className="border-2 border-dashed border-slate-700 rounded-xl p-10 text-center hover:border-slate-600 hover:bg-slate-800/30 transition-all duration-300 cursor-pointer"
          onClick={() => document.getElementById('file-input')?.click()}
        >
          <div className="bg-slate-800/50 w-16 h-16 rounded-xl flex items-center justify-center mx-auto mb-4 border border-slate-700">
            {file ? (
              <CheckCircle2 className="w-8 h-8 text-emerald-400" />
            ) : (
              <Upload className="w-8 h-8 text-slate-500" />
            )}
          </div>
          <input
            type="file"
            onChange={handleFileChange}
            accept=".csv,.json,.txt"
            className="hidden"
            id="file-input"
            disabled={loading}
          />
          <label
            htmlFor="file-input"
            className="cursor-pointer text-sm"
          >
            {file ? (
              <div>
                <p className="text-emerald-400 font-medium mb-1">{file.name}</p>
                <p className="text-slate-500 text-xs">{(file.size / 1024).toFixed(1)} KB</p>
              </div>
            ) : (
              <div>
                <p className="text-slate-300 font-medium mb-1">Click to select or drag a log file</p>
                <p className="text-slate-600 text-xs">Supports CSV, JSON, and TXT formats</p>
              </div>
            )}
          </label>
        </div>

        <button
          onClick={handleUpload}
          disabled={!file || loading}
          className="mt-4 w-full bg-red-600 hover:bg-red-500 disabled:bg-slate-800 disabled:text-slate-600 text-white font-semibold py-3 px-4 rounded-xl transition-all flex items-center justify-center gap-2 text-sm"
        >
          {loading ? (
            <>
              <Loader className="w-4 h-4 animate-spin" />
              Analyzing Logs...
            </>
          ) : (
            <>
              <Upload className="w-4 h-4" />
              Upload &amp; Analyze
            </>
          )}
        </button>

        {error && (
          <div className="mt-4 bg-red-500/10 border border-red-500/20 text-red-400 px-4 py-3 rounded-lg text-sm flex items-center gap-2">
            <AlertCircle className="w-4 h-4 flex-shrink-0" />
            {error}
          </div>
        )}
      </div>

      {result && (
        <div className="glass-card p-6 animate-fade-in">
          <h3 className="text-lg font-bold text-white mb-5">Analysis Results</h3>

          <div className="grid grid-cols-3 gap-4 mb-6">
            <div className="bg-slate-800/50 border border-slate-700/50 rounded-lg p-4 text-center">
              <FileText className="w-5 h-5 text-cyan-400 mx-auto mb-2" />
              <p className="text-2xl font-bold text-white">{result.logs_processed}</p>
              <p className="text-xs text-slate-500 uppercase tracking-wider mt-1">Logs Processed</p>
            </div>
            <div className="bg-slate-800/50 border border-slate-700/50 rounded-lg p-4 text-center">
              <AlertCircle className="w-5 h-5 text-red-400 mx-auto mb-2" />
              <p className="text-2xl font-bold text-white">{result.alerts_generated}</p>
              <p className="text-xs text-slate-500 uppercase tracking-wider mt-1">Alerts</p>
            </div>
            <div className="bg-slate-800/50 border border-slate-700/50 rounded-lg p-4 text-center">
              <AlertCircle className="w-5 h-5 text-amber-400 mx-auto mb-2" />
              <p className="text-2xl font-bold text-amber-400">{result.statistics.critical_alerts || 0}</p>
              <p className="text-xs text-slate-500 uppercase tracking-wider mt-1">Critical</p>
            </div>
          </div>

          {result.alerts.length > 0 ? (
            <div>
              <h4 className="text-sm font-semibold text-slate-300 mb-3 uppercase tracking-wider">Detected Threats</h4>
              <div className="space-y-2">
                {result.alerts.map((alert) => (
                  <AlertCard
                    key={alert.alert_id}
                    alertId={alert.alert_id}
                    attackType={alert.attack_type}
                    severity={alert.severity_level as any}
                    sourceIp={alert.source_ip}
                    description={alert.description}
                    timestamp={alert.timestamp}
                    recommendedAction={alert.recommended_action}
                    confidence={alert.confidence_score}
                  />
                ))}
              </div>
            </div>
          ) : (
            <div className="text-center py-8">
              <CheckCircle2 className="w-12 h-12 text-emerald-500 mx-auto mb-3" />
              <p className="text-emerald-400 font-medium">No threats detected</p>
              <p className="text-sm text-slate-500">The uploaded logs appear clean.</p>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
