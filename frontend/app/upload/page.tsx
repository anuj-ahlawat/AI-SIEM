'use client';

import { LogUploader } from '@/components/LogUploader';
import { Navbar } from '@/components/Navbar';

export default function UploadPage() {
  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-950 via-slate-900 to-slate-950">
      <Navbar />
      <main className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 pt-24 pb-8">
        <LogUploader />
      </main>
    </div>
  );
}
