import React from 'react';
import { Link } from 'react-router-dom';
import { ShieldCheck, Cpu, BarChart3, FileCode, Lock, ArrowRight, CheckCircle } from 'lucide-react';

export const LandingPage = () => {
  return (
    <div className="min-h-screen bg-[#0B1120] text-[#F8FAFC]">
      {/* Navbar */}
      <nav className="border-b border-[#1E293B] bg-[#111827]/80 backdrop-blur sticky top-0 z-50">
        <div className="max-w-7xl mx-auto px-6 h-20 flex items-center justify-between">
          <div className="flex items-center space-x-3">
            <div className="p-2.5 bg-[#6366F1]/15 rounded-xl text-[#6366F1]">
              <ShieldCheck className="w-8 h-8" />
            </div>
            <div>
              <span className="text-lg font-bold tracking-tight text-white">SecAI-Detect</span>
              <span className="block text-xs text-slate-400">Explainable AI Vulnerability Scanner</span>
            </div>
          </div>
          <div className="flex items-center space-x-4">
            <Link
              to="/login"
              className="px-5 py-2.5 text-sm font-medium text-slate-300 hover:text-white transition-colors"
            >
              Sign In
            </Link>
            <Link
              to="/register"
              className="px-5 py-2.5 bg-[#6366F1] hover:bg-[#5254D8] text-white text-sm font-medium rounded-xl shadow-lg shadow-[#6366F1]/25 transition-all"
            >
              Get Started
            </Link>
          </div>
        </div>
      </nav>

      {/* Hero Section */}
      <section className="max-w-7xl mx-auto px-6 py-20 text-center relative overflow-hidden">
        <div className="absolute inset-0 bg-gradient-to-tr from-[#6366F1]/10 via-transparent to-[#06B6D4]/10 rounded-3xl filter blur-3xl pointer-events-none"></div>
        <div className="inline-flex items-center space-x-2 px-4 py-2 bg-[#172033] border border-[#1E293B] rounded-full text-xs font-medium text-[#06B6D4] mb-8">
          <Cpu className="w-4 h-4" />
          <span>Static Analysis + Explainable Token Attribution</span>
        </div>
        <h1 className="text-5xl md:text-6xl font-extrabold tracking-tight text-white max-w-4xl mx-auto leading-tight mb-6">
          Early Detection & Explainable AI for Source Code Vulnerabilities
        </h1>
        <p className="text-lg md:text-xl text-slate-400 max-w-2xl mx-auto mb-10">
          A security scanning platform combining rule-based static analysis with explainable token attribution to detect and explain vulnerabilities in Python, Java, and PHP code.
        </p>
        <div className="flex items-center justify-center space-x-4">
          <Link
            to="/register"
            className="px-8 py-4 bg-[#6366F1] hover:bg-[#5254D8] text-white font-semibold rounded-xl shadow-xl shadow-[#6366F1]/30 flex items-center space-x-2 transition-all"
          >
            <span>Start Security Scan</span>
            <ArrowRight className="w-5 h-5" />
          </Link>
          <Link
            to="/login"
            className="px-8 py-4 bg-[#172033] hover:bg-[#1E293B] border border-[#1E293B] text-white font-semibold rounded-xl transition-all"
          >
            Sign In to Dashboard
          </Link>
        </div>
      </section>

      {/* Features Grid */}
      <section className="max-w-7xl mx-auto px-6 py-20 border-t border-[#1E293B]">
        <div className="text-center max-w-2xl mx-auto mb-16">
          <h2 className="text-3xl font-bold text-white mb-4">Enterprise-Grade Security Architecture</h2>
          <p className="text-slate-400">Everything needed for comprehensive code security review and academic research evaluation.</p>
        </div>
        <div className="grid md:grid-cols-3 gap-8">
          <div className="bg-[#172033] p-8 rounded-2xl border border-[#1E293B]">
            <div className="w-12 h-12 bg-[#6366F1]/15 rounded-xl flex items-center justify-center text-[#6366F1] mb-6">
              <Cpu className="w-6 h-6" />
            </div>
            <h3 className="text-xl font-bold text-white mb-3">Hybrid Detection Engine</h3>
            <p className="text-sm text-slate-400 leading-relaxed">
              Built-in CWE rules detect SQL injection, XSS, hardcoded secrets, command injection, path traversal and weak cryptography.
            </p>
          </div>
          <div className="bg-[#172033] p-8 rounded-2xl border border-[#1E293B]">
            <div className="w-12 h-12 bg-[#06B6D4]/15 rounded-xl flex items-center justify-center text-[#06B6D4] mb-6">
              <BarChart3 className="w-6 h-6" />
            </div>
            <h3 className="text-xl font-bold text-white mb-3">Explainable Model Attribution</h3>
            <p className="text-sm text-slate-400 leading-relaxed">
              Rule findings are scored by trained per-CWE ML detectors. Every finding shows the exact code lines, model confidence, and token-level contribution so reviewers can see why it was flagged.
            </p>
          </div>
          <div className="bg-[#172033] p-8 rounded-2xl border border-[#1E293B]">
            <div className="w-12 h-12 bg-[#22C55E]/15 rounded-xl flex items-center justify-center text-[#22C55E] mb-6">
              <FileCode className="w-6 h-6" />
            </div>
            <h3 className="text-xl font-bold text-white mb-3">Multi-Language Support</h3>
            <p className="text-sm text-slate-400 leading-relaxed">
              Native analysis for Python (.py), Java (.java), and PHP (.php) using built-in language-aware security rule sets.
            </p>
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="border-t border-[#1E293B] py-12 text-center text-xs text-slate-500">
        <p>Final Year B.Tech Computer Science Project | Explainable AI-Based Framework for Early Detection of Vulnerabilities in Source Code</p>
      </footer>
    </div>
  );
};
