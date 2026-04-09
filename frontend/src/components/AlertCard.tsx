'use client';

import React, { useState } from 'react';
import { AlertCircle, AlertTriangle, CheckCircle, Info } from 'lucide-react';
import { SeverityLevel, SOCExplanation } from '@/lib/types';
import { siemClient } from '@/lib/api-client';

interface AlertCardProps {
  alertId: string;
  attackType: string;
  severity: SeverityLevel;
  sourceIp: string;
  description: string;
  timestamp: string;
  recommendedAction: string;
  confidence: number;
}

export const AlertCard: React.FC<AlertCardProps> = ({
  alertId,
  attackType,
  severity,
  sourceIp,
  description,
  timestamp,
  recommendedAction,
  confidence,
}) => {
  const [explanation, setExplanation] = useState<SOCExplanation | null>(null);
  const [loadingAssistant, setLoadingAssistant] = useState(false);

  const getSeverityColor = (sev: SeverityLevel) => {
    switch (sev) {
      case 'Critical':
        return 'bg-red-500/10 border-red-500/40 text-red-200';
      case 'High':
        return 'bg-orange-500/10 border-orange-500/40 text-orange-200';
      case 'Medium':
        return 'bg-yellow-500/10 border-yellow-500/40 text-yellow-200';
      case 'Low':
        return 'bg-green-500/10 border-green-500/40 text-green-200';
      default:
        return 'bg-slate-800/70 border-slate-600 text-slate-200';
    }
  };

  const handleExplain = async () => {
    setLoadingAssistant(true);
    try {
      const response = await siemClient.explainAlert({
        attack_type: attackType,
        severity_level: severity,
        source_ip: sourceIp,
        description,
        recommended_action: recommendedAction,
      });
      setExplanation(response.data);
    } catch (_err) {
      setExplanation({
        summary: 'AI explanation is unavailable right now.',
        likely_cause: 'The assistant service could not be reached.',
        mitigation_steps: ['Use the recommended action and review correlated alerts manually.'],
        containment_priority: 'Manual Review',
      });
    } finally {
      setLoadingAssistant(false);
    }
  };

  const getSeverityIcon = (sev: SeverityLevel) => {
    switch (sev) {
      case 'Critical':
        return <AlertCircle className="w-5 h-5 text-red-400" />;
      case 'High':
        return <AlertTriangle className="w-5 h-5 text-orange-400" />;
      case 'Medium':
        return <Info className="w-5 h-5 text-yellow-400" />;
      case 'Low':
        return <CheckCircle className="w-5 h-5 text-green-400" />;
      default:
        return <Info className="w-5 h-5 text-slate-400" />;
    }
  };

  return (
    <div className={`border-l-4 rounded ${getSeverityColor(severity)} p-4 mb-4`}>
      <div className="flex items-start gap-3">
        {getSeverityIcon(severity)}
        <div className="flex-1">
          <div className="flex justify-between items-start mb-2">
            <h3 className="font-semibold text-sm">{attackType}</h3>
            <span className="text-xs font-medium bg-slate-900/60 px-2 py-1 rounded">
              {severity}
            </span>
          </div>
          <p className="text-[11px] text-slate-400 mb-2">Alert ID: {alertId}</p>
          <p className="text-sm mb-2">{description}</p>
          <div className="grid grid-cols-2 gap-2 text-xs mb-2">
            <div>
              <span className="font-semibold">Source IP:</span> {sourceIp}
            </div>
            <div>
              <span className="font-semibold">Confidence:</span> {(confidence * 100).toFixed(1)}%
            </div>
          </div>
          <div className="bg-slate-900/50 p-2 rounded text-xs mb-2">
            <p className="font-semibold mb-1">Recommended Action:</p>
            <p>{recommendedAction}</p>
          </div>
          <button
            onClick={handleExplain}
            disabled={loadingAssistant}
            className="text-xs bg-slate-800 text-white px-3 py-1 rounded hover:bg-slate-700 disabled:opacity-60 mb-2"
          >
            {loadingAssistant ? 'Analyzing...' : 'AI SOC Assistant'}
          </button>
          {explanation && (
            <div className="bg-slate-900/50 border border-slate-700 p-2 rounded text-xs mb-2">
              <p className="font-semibold mb-1">AI Summary:</p>
              <p className="mb-1">{explanation.summary}</p>
              <p className="mb-1"><span className="font-semibold">Likely Cause:</span> {explanation.likely_cause}</p>
              <p className="mb-1"><span className="font-semibold">Containment:</span> {explanation.containment_priority}</p>
              <p className="font-semibold">Mitigation Steps:</p>
              <ul className="list-disc ml-4">
                {explanation.mitigation_steps.map((step, idx) => (
                  <li key={idx}>{step}</li>
                ))}
              </ul>
            </div>
          )}
          <p className="text-xs opacity-75">{new Date(timestamp).toLocaleString()}</p>
        </div>
      </div>
    </div>
  );
};
