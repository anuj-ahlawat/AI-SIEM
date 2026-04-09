'use client';

import React, { useState } from 'react';
import { Upload, Loader } from 'lucide-react';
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
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Failed to upload logs');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="w-full">
      <div className="glass-card p-6 mb-6">
        <h2 className="text-2xl font-bold text-slate-100 mb-4">Upload Security Logs</h2>

        <div className="border-2 border-dashed border-slate-700 rounded-lg p-8 text-center hover:border-slate-500 transition">
          <Upload className="w-12 h-12 text-slate-500 mx-auto mb-3" />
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
            className="cursor-pointer text-blue-400 hover:text-blue-300 font-medium"
          >
            Click to select or drag and drop
          </label>
          <p className="text-slate-500 text-sm mt-2">CSV, JSON, or TXT files</p>

          {file && (
            <div className="mt-4">
              <p className="text-green-400 font-medium">✓ {file.name} selected</p>
              <p className="text-slate-400 text-sm">{(file.size / 1024).toFixed(2)} KB</p>
            </div>
          )}
        </div>

        <button
          onClick={handleUpload}
          disabled={!file || loading}
          className="mt-4 w-full bg-blue-600 hover:bg-blue-700 disabled:bg-slate-600 text-white font-bold py-2 px-4 rounded transition flex items-center justify-center gap-2"
        >
          {loading ? (
            <>
              <Loader className="w-4 h-4 animate-spin" />
              Analyzing Logs...
            </>
          ) : (
            'Upload & Analyze'
          )}
        </button>

        {error && (
          <div className="mt-4 bg-red-500/10 border border-red-500/40 text-red-300 px-4 py-3 rounded">
            {error}
          </div>
        )}
      </div>

      {result && (
        <div className="glass-card p-6">
          <h3 className="text-xl font-bold text-slate-100 mb-4">Analysis Results</h3>

          <div className="grid grid-cols-3 gap-4 mb-6">
            <div className="bg-blue-500/10 border border-blue-500/20 p-4 rounded">
              <p className="text-slate-400 text-sm">Logs Processed</p>
              <p className="text-2xl font-bold text-blue-300">{result.logs_processed}</p>
            </div>
            <div className="bg-red-500/10 border border-red-500/20 p-4 rounded">
              <p className="text-slate-400 text-sm">Alerts Generated</p>
              <p className="text-2xl font-bold text-red-300">{result.alerts_generated}</p>
            </div>
            <div className="bg-amber-500/10 border border-amber-500/20 p-4 rounded">
              <p className="text-slate-400 text-sm">Critical Alerts</p>
              <p className="text-2xl font-bold text-amber-300">
                {result.statistics.critical_alerts}
              </p>
            </div>
          </div>

          {result.alerts.length > 0 ? (
            <div>
              <h4 className="text-lg font-semibold text-slate-100 mb-4">Detected Threats</h4>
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
          ) : (
            <div className="text-center text-slate-400 py-8">
              <p>No threats detected in this log file.</p>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
