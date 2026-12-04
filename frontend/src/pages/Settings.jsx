import React from 'react';
import { useAuth } from '../context/AuthContext';
import { Settings as SettingsIcon, User, Cpu, Shield, Database } from 'lucide-react';

export const Settings = () => {
  const { user } = useAuth();

  return (
    <div className="max-w-4xl mx-auto space-y-8">
      <div>
        <h1 className="text-2xl font-bold text-white tracking-tight">Platform Settings & Configuration</h1>
        <p className="text-xs text-slate-400 mt-1">Manage user account profile, database settings, and detection engine information</p>
      </div>

      {/* User Profile Card */}
      <div className="bg-[#172033] border border-[#1E293B] rounded-2xl p-6 space-y-4">
        <div className="flex items-center space-x-3 border-b border-[#1E293B] pb-4">
          <User className="w-5 h-5 text-[#6366F1]" />
          <h3 className="text-base font-bold text-white">User Profile Information</h3>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6 text-sm">
          <div>
            <span className="text-xs text-slate-400 block mb-1">Full Name</span>
            <span className="font-semibold text-white">{user?.name || 'Developer'}</span>
          </div>
          <div>
            <span className="text-xs text-slate-400 block mb-1">Email Address</span>
            <span className="font-semibold text-white">{user?.email || 'user@btech.edu'}</span>
          </div>
          <div>
            <span className="text-xs text-slate-400 block mb-1">Role</span>
            <span className="px-2.5 py-1 bg-[#06B6D4]/15 text-[#06B6D4] rounded-full text-xs font-semibold uppercase">
              {user?.role || 'Developer'}
            </span>
          </div>
        </div>
      </div>

      {/* AI Model & Database Info */}
      <div className="bg-[#172033] border border-[#1E293B] rounded-2xl p-6 space-y-4">
        <div className="flex items-center space-x-3 border-b border-[#1E293B] pb-4">
          <Cpu className="w-5 h-5 text-[#6366F1]" />
          <h3 className="text-base font-bold text-white">Detection Engine & Database Architecture</h3>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6 text-sm">
          <div>
            <span className="text-xs text-slate-400 block mb-1">Detection Engine</span>
            <span className="font-semibold text-white">Hybrid: CWE rules + trained per-CWE ML detectors</span>
          </div>
          <div>
            <span className="text-xs text-slate-400 block mb-1">Trained Model</span>
            <span className="font-semibold text-white">SecAI-CWE-Detectors v1.0.0 (Python, Java, PHP)</span>
          </div>
          <div>
            <span className="text-xs text-slate-400 block mb-1">Explainability</span>
            <span className="font-semibold text-white">Linear coefficient attribution (TF-IDF + structural features)</span>
          </div>
          <div>
            <span className="text-xs text-slate-400 block mb-1">Database Engine</span>
            <span className="font-semibold text-[#22C55E]">MongoDB (optional) / Embedded JSON store</span>
          </div>
          <div>
            <span className="text-xs text-slate-400 block mb-1">External Tools Required</span>
            <span className="font-semibold text-white">None</span>
          </div>
        </div>
      </div>
    </div>
  );
};
