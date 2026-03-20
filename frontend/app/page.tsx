'use client';

import Link from 'next/link';
import { Shield, AlertCircle, BarChart3, Upload, Lock, Zap, TrendingUp, Activity, Eye, Cpu } from 'lucide-react';

export default function Home() {
  return (
    <div className="min-h-screen">
      {/* Hero Section */}
      <section className="relative overflow-hidden">
        {/* Background grid effect */}
        <div className="absolute inset-0 opacity-5" style={{
          backgroundImage: 'linear-gradient(rgba(239,68,68,0.3) 1px, transparent 1px), linear-gradient(90deg, rgba(239,68,68,0.3) 1px, transparent 1px)',
          backgroundSize: '60px 60px'
        }} />

        <div className="relative max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-24">
          <div className="text-center mb-20 animate-fade-in">
            <div className="inline-flex items-center gap-2 bg-red-500/10 border border-red-500/20 rounded-full px-4 py-1.5 mb-8">
              <Activity className="w-3.5 h-3.5 text-red-400" />
              <span className="text-red-400 text-xs font-medium tracking-wide uppercase">Threat Detection Active</span>
            </div>

            <h1 className="text-5xl md:text-7xl font-bold mb-6 leading-tight">
              <span className="text-white">AI-Powered </span>
              <span className="bg-gradient-to-r from-red-500 via-orange-500 to-amber-500 bg-clip-text text-transparent">
                SIEM Platform
              </span>
            </h1>

            <p className="text-lg text-slate-400 mb-10 max-w-2xl mx-auto leading-relaxed">
              Advanced threat detection and security monitoring with multi-engine analysis, 
              machine learning anomaly detection, and real-time SOC dashboard.
            </p>

            <div className="flex flex-col sm:flex-row gap-4 justify-center">
              <Link href="/dashboard">
                <button className="group bg-gradient-to-r from-red-600 to-red-700 hover:from-red-500 hover:to-red-600 text-white font-semibold py-3.5 px-8 rounded-xl transition-all duration-300 flex items-center gap-2 shadow-lg shadow-red-500/25 hover:shadow-red-500/40">
                  <BarChart3 className="w-5 h-5 group-hover:scale-110 transition-transform" />
                  View Dashboard
                </button>
              </Link>
              <Link href="/upload">
                <button className="group bg-slate-800 hover:bg-slate-700 text-slate-200 font-semibold py-3.5 px-8 rounded-xl transition-all duration-300 flex items-center gap-2 border border-slate-700 hover:border-slate-600">
                  <Upload className="w-5 h-5 group-hover:scale-110 transition-transform" />
                  Upload Logs
                </button>
              </Link>
            </div>
          </div>

          {/* Stats Row */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-20 animate-slide-up" style={{ animationDelay: '0.2s' }}>
            {[
              { label: 'Detection Engines', value: '5', icon: Cpu, color: 'text-red-400' },
              { label: 'Attack Categories', value: '16+', icon: AlertCircle, color: 'text-cyan-400' },
              { label: 'Log Formats', value: '3', icon: Eye, color: 'text-emerald-400' },
              { label: 'Real-time', value: 'Yes', icon: Activity, color: 'text-amber-400' },
            ].map((stat, i) => (
              <div key={i} className="glass-card p-5 text-center group hover:border-slate-600 transition-all duration-300">
                <stat.icon className={`w-6 h-6 ${stat.color} mx-auto mb-2 group-hover:scale-110 transition-transform`} />
                <p className="text-2xl font-bold text-white mb-1">{stat.value}</p>
                <p className="text-xs text-slate-500 uppercase tracking-wider">{stat.label}</p>
              </div>
            ))}
          </div>

          {/* Features Grid */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-20">
            {[
              {
                icon: Lock,
                title: 'Multi-Engine Detection',
                desc: 'Rule-based, signature, ML anomaly detection, threat intelligence, and event correlation engines work together.',
                color: 'text-red-400',
                border: 'hover:border-red-500/40',
                glow: 'group-hover:shadow-red-500/5',
              },
              {
                icon: Zap,
                title: 'Real-time Analysis',
                desc: 'Upload logs and get instant threat analysis with severity scoring, attack classification, and remediation advice.',
                color: 'text-cyan-400',
                border: 'hover:border-cyan-500/40',
                glow: 'group-hover:shadow-cyan-500/5',
              },
              {
                icon: TrendingUp,
                title: 'SOC Dashboard',
                desc: 'Comprehensive security overview with attack timelines, top attacker IPs, severity distribution, and alert panels.',
                color: 'text-emerald-400',
                border: 'hover:border-emerald-500/40',
                glow: 'group-hover:shadow-emerald-500/5',
              },
            ].map((feature, i) => (
              <div
                key={i}
                className={`group glass-card p-7 transition-all duration-300 ${feature.border} ${feature.glow} hover:shadow-lg`}
                style={{ animationDelay: `${0.3 + i * 0.1}s` }}
              >
                <feature.icon className={`w-10 h-10 ${feature.color} mb-4 group-hover:scale-110 transition-transform duration-300`} />
                <h3 className="text-lg font-bold text-white mb-2">{feature.title}</h3>
                <p className="text-sm text-slate-400 leading-relaxed">{feature.desc}</p>
              </div>
            ))}
          </div>

          {/* Detection Engines */}
          <div className="glass-card p-8 mb-12">
            <h2 className="text-xl font-bold text-white mb-6 text-center">Detection Engines</h2>
            <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
              {[
                { name: 'Rule-Based', desc: 'Brute force, port scan', color: 'border-red-500/30' },
                { name: 'Signature', desc: 'SQLi, XSS, CMDi', color: 'border-orange-500/30' },
                { name: 'ML Anomaly', desc: 'Isolation Forest', color: 'border-cyan-500/30' },
                { name: 'Threat Intel', desc: 'Malicious IP/domain', color: 'border-emerald-500/30' },
                { name: 'Correlation', desc: 'Multi-event chains', color: 'border-purple-500/30' },
              ].map((engine, i) => (
                <div key={i} className={`bg-slate-800/50 border ${engine.color} rounded-lg p-4 text-center`}>
                  <p className="text-sm font-semibold text-white mb-1">{engine.name}</p>
                  <p className="text-xs text-slate-500">{engine.desc}</p>
                </div>
              ))}
            </div>
          </div>

          {/* CTA */}
          <div className="text-center">
            <Link href="/dashboard">
              <button className="bg-gradient-to-r from-slate-700 to-slate-800 hover:from-slate-600 hover:to-slate-700 text-white font-semibold py-3 px-12 rounded-xl transition-all duration-300 border border-slate-600">
                Get Started
              </button>
            </Link>
          </div>
        </div>
      </section>
    </div>
  );
}
