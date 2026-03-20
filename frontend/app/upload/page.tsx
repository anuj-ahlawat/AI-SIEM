'use client';

import { LogUploader } from '@/components/LogUploader';

export default function UploadPage() {
  return (
    <div className="min-h-screen">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        <div className="mb-6">
          <h1 className="text-2xl font-bold text-white">Upload &amp; Analyze</h1>
          <p className="text-sm text-slate-500 mt-1">Upload security log files for threat analysis</p>
        </div>
        <LogUploader />
      </div>
    </div>
  );
}
