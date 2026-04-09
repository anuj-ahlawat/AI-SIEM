'use client';

import Link from 'next/link';
import { Shield, BarChart3, Upload, Lock, Zap, TrendingUp } from 'lucide-react';
import { Navbar } from '@/components/Navbar';

export default function Home() {
  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-900 via-slate-800 to-slate-900">
      <Navbar />

      {/* Hero Section */}
      <main className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 pt-28 pb-20">
        <div className="text-center mb-20">
          <div className="flex items-center justify-center gap-2 mb-6">
            <Shield className="w-10 h-10 text-red-500" />
            <h1 className="text-5xl md:text-6xl font-bold text-white">
              AI-Powered SIEM Platform
            </h1>
          </div>
          <p className="text-xl text-slate-300 mb-8 max-w-2xl mx-auto">
            Advanced threat detection and security monitoring with machine learning-powered anomaly detection
          </p>
          <div className="flex flex-col sm:flex-row gap-4 justify-center">
            <Link href="/dashboard">
              <button className="bg-red-600 hover:bg-red-700 text-white font-bold py-3 px-8 rounded-lg transition flex items-center gap-2">
                <BarChart3 className="w-5 h-5" />
                View Dashboard
              </button>
            </Link>
            <Link href="/upload">
              <button className="bg-slate-700 hover:bg-slate-600 text-white font-bold py-3 px-8 rounded-lg transition flex items-center gap-2">
                <Upload className="w-5 h-5" />
                Upload Logs
              </button>
            </Link>
          </div>
        </div>

        {/* Features Section */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-8 mb-20">
          <div className="bg-slate-800/50 border border-slate-700 rounded-lg p-6 hover:border-red-500 transition">
            <div className="flex items-center gap-3 mb-4">
              <Lock className="w-8 h-8 text-red-500" />
              <h3 className="text-xl font-bold text-white">Multi-Engine Detection</h3>
            </div>
            <p className="text-slate-300 text-sm">5 advanced detection engines working together</p>
          </div>

          <div className="bg-slate-800/50 border border-slate-700 rounded-lg p-6 hover:border-blue-500 transition">
            <div className="flex items-center gap-3 mb-4">
              <Zap className="w-8 h-8 text-blue-500" />
              <h3 className="text-xl font-bold text-white">Real-time Analysis</h3>
            </div>
            <p className="text-slate-300 text-sm">Process logs instantly and generate alerts</p>
          </div>

          <div className="bg-slate-800/50 border border-slate-700 rounded-lg p-6 hover:border-green-500 transition">
            <div className="flex items-center gap-3 mb-4">
              <TrendingUp className="w-8 h-8 text-green-500" />
              <h3 className="text-xl font-bold text-white">Comprehensive Dashboard</h3>
            </div>
            <p className="text-slate-300 text-sm">Visualize security metrics and threats</p>
          </div>
        </div>

        {/* Call to Action */}
        <div className="text-center">
          <Link href="/dashboard">
            <button className="bg-blue-600 hover:bg-blue-700 text-white font-bold py-3 px-12 rounded-lg transition">
              Get Started
            </button>
          </Link>
        </div>
      </main>
    </div>
  );
}
