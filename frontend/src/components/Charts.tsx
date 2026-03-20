'use client';

import React from 'react';
import {
  LineChart,
  Line,
  BarChart,
  Bar,
  PieChart,
  Pie,
  Cell,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from 'recharts';

interface ChartProps {
  data: any[];
  title?: string;
  className?: string;
}

const COLORS = ['#ef4444', '#f97316', '#eab308', '#06b6d4', '#10b981', '#8b5cf6', '#ec4899', '#6366f1'];

export const LineChartComponent: React.FC<ChartProps> = ({ data, title, className = '' }) => (
  <div className={className}>
    {title && <h3 className="text-sm font-semibold text-slate-300 mb-4 uppercase tracking-wider">{title}</h3>}
    <ResponsiveContainer width="100%" height={280}>
      <LineChart data={data}>
        <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
        <XAxis dataKey="hour" stroke="#475569" fontSize={12} />
        <YAxis stroke="#475569" fontSize={12} />
        <Tooltip
          contentStyle={{
            backgroundColor: '#0f172a',
            border: '1px solid #334155',
            borderRadius: '8px',
            color: '#e2e8f0',
          }}
        />
        <Line
          type="monotone"
          dataKey="count"
          stroke="#ef4444"
          strokeWidth={2}
          dot={{ fill: '#ef4444', strokeWidth: 0, r: 4 }}
          activeDot={{ r: 6, fill: '#ef4444', stroke: '#fca5a5', strokeWidth: 2 }}
        />
      </LineChart>
    </ResponsiveContainer>
  </div>
);

export const BarChartComponent: React.FC<ChartProps> = ({ data, title, className = '' }) => (
  <div className={className}>
    {title && <h3 className="text-sm font-semibold text-slate-300 mb-4 uppercase tracking-wider">{title}</h3>}
    <ResponsiveContainer width="100%" height={280}>
      <BarChart data={data}>
        <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
        <XAxis dataKey="type" angle={-35} textAnchor="end" height={80} stroke="#475569" fontSize={11} />
        <YAxis stroke="#475569" fontSize={12} />
        <Tooltip
          contentStyle={{
            backgroundColor: '#0f172a',
            border: '1px solid #334155',
            borderRadius: '8px',
            color: '#e2e8f0',
          }}
        />
        <Bar dataKey="count" radius={[4, 4, 0, 0]}>
          {data.map((_, index) => (
            <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
          ))}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  </div>
);

export const PieChartComponent: React.FC<ChartProps> = ({ data, title, className = '' }) => (
  <div className={className}>
    {title && <h3 className="text-sm font-semibold text-slate-300 mb-4 uppercase tracking-wider">{title}</h3>}
    <ResponsiveContainer width="100%" height={280}>
      <PieChart>
        <Pie
          data={data}
          cx="50%"
          cy="50%"
          labelLine={false}
          label={({ name, value }) => `${name}: ${value}`}
          outerRadius={100}
          fill="#8884d8"
          dataKey="count"
          stroke="#0f172a"
          strokeWidth={2}
        >
          {data.map((_, index) => (
            <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
          ))}
        </Pie>
        <Tooltip
          contentStyle={{
            backgroundColor: '#0f172a',
            border: '1px solid #334155',
            borderRadius: '8px',
            color: '#e2e8f0',
          }}
        />
      </PieChart>
    </ResponsiveContainer>
  </div>
);
