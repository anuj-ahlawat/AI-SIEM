import React from 'react';
import { AlertCircle, AlertTriangle, CheckCircle, Info, Clock, Crosshair } from 'lucide-react';
import { SeverityLevel } from '@/lib/types';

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
  attackType,
  severity,
  sourceIp,
  description,
  timestamp,
  recommendedAction,
  confidence,
}) => {
  const getSeverityClasses = (sev: SeverityLevel) => {
    switch (sev) {
      case 'Critical':
        return 'border-l-red-500 bg-red-500/5';
      case 'High':
        return 'border-l-orange-500 bg-orange-500/5';
      case 'Medium':
        return 'border-l-amber-500 bg-amber-500/5';
      case 'Low':
        return 'border-l-emerald-500 bg-emerald-500/5';
      default:
        return 'border-l-slate-500 bg-slate-500/5';
    }
  };

  const getSeverityBadge = (sev: SeverityLevel) => {
    const map: Record<string, string> = {
      Critical: 'severity-critical',
      High: 'severity-high',
      Medium: 'severity-medium',
      Low: 'severity-low',
    };
    return map[sev] || 'severity-low';
  };

  const getSeverityIcon = (sev: SeverityLevel) => {
    const size = 'w-5 h-5';
    switch (sev) {
      case 'Critical':
        return <AlertCircle className={`${size} text-red-400`} />;
      case 'High':
        return <AlertTriangle className={`${size} text-orange-400`} />;
      case 'Medium':
        return <Info className={`${size} text-amber-400`} />;
      case 'Low':
        return <CheckCircle className={`${size} text-emerald-400`} />;
      default:
        return <Info className={`${size} text-slate-400`} />;
    }
  };

  return (
    <div className={`border-l-4 rounded-lg ${getSeverityClasses(severity)} bg-slate-800/40 border border-slate-700/50 p-4 mb-3 transition-all duration-200 hover:bg-slate-800/60`}>
      <div className="flex items-start gap-3">
        {getSeverityIcon(severity)}
        <div className="flex-1 min-w-0">
          <div className="flex justify-between items-start mb-2 gap-2">
            <h3 className="font-semibold text-white text-sm">{attackType}</h3>
            <span className={`px-2 py-0.5 rounded text-xs font-semibold whitespace-nowrap ${getSeverityBadge(severity)}`}>
              {severity}
            </span>
          </div>
          <p className="text-sm text-slate-400 mb-3">{description}</p>
          <div className="flex flex-wrap gap-4 text-xs text-slate-500 mb-3">
            <div className="flex items-center gap-1">
              <Crosshair className="w-3 h-3" />
              <span className="font-mono text-cyan-400">{sourceIp}</span>
            </div>
            <div className="flex items-center gap-1">
              <Clock className="w-3 h-3" />
              <span>{new Date(timestamp).toLocaleString()}</span>
            </div>
            <div>
              <span className="text-slate-600">Confidence: </span>
              <span className="text-slate-300 font-medium">{(confidence * 100).toFixed(0)}%</span>
            </div>
          </div>
          <div className="bg-slate-900/50 border border-slate-700/50 rounded-md p-2.5">
            <p className="text-xs text-slate-500 font-semibold mb-0.5">Recommended Action</p>
            <p className="text-xs text-slate-300">{recommendedAction}</p>
          </div>
        </div>
      </div>
    </div>
  );
};
