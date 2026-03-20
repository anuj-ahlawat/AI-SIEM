'use client';

import { Dashboard } from '@/components/Dashboard';

export default function DashboardPage() {
  return (
    <div className="min-h-screen">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        <div className="mb-6">
          <h1 className="text-2xl font-bold text-white">Security Dashboard</h1>
          <p className="text-sm text-slate-500 mt-1">Real-time security overview and threat monitoring</p>
        </div>
        <Dashboard />
      </div>
    </div>
  );
}
