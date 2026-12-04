import React from 'react';
import { Outlet, Link, useNavigate, useLocation } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import {
  ShieldCheck,
  LayoutDashboard,
  UploadCloud,
  FileText,
  History,
  Settings,
  LogOut,
  Cpu,
  Lock
} from 'lucide-react';

export const DashboardLayout = () => {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const handleLogout = () => {
    logout();
    navigate('/login');
  };

  const navItems = [
    { path: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
    { path: '/upload', label: 'Scan Code', icon: UploadCloud },
    { path: '/history', label: 'Scan History', icon: History },
    { path: '/reports', label: 'Security Reports', icon: FileText },
    { path: '/settings', label: 'Settings', icon: Settings },
  ];

  return (
    <div className="min-h-screen bg-[#0B1120] text-[#F8FAFC] flex">
      {/* Sidebar */}
      <aside className="w-64 bg-[#111827] border-r border-[#1E293B] flex flex-col">
        <div className="p-6 flex items-center space-x-3 border-b border-[#1E293B]">
          <div className="p-2 bg-[#6366F1]/15 rounded-xl text-[#6366F1]">
            <ShieldCheck className="w-7 h-7" />
          </div>
          <div>
            <h1 className="font-bold text-base tracking-tight text-white">SecAI-Detect</h1>
            <p className="text-xs text-slate-400">Explainable AI Framework</p>
          </div>
        </div>

        <nav className="flex-1 px-4 py-6 space-y-1.5">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = location.pathname === item.path;
            return (
              <Link
                key={item.path}
                to={item.path}
                className={`flex items-center space-x-3 px-4 py-3 rounded-xl text-sm font-medium transition-all ${
                  isActive
                    ? 'bg-[#6366F1] text-white shadow-lg shadow-[#6366F1]/20'
                    : 'text-slate-400 hover:bg-[#172033] hover:text-white'
                }`}
              >
                <Icon className="w-5 h-5" />
                <span>{item.label}</span>
              </Link>
            );
          })}
        </nav>

        {/* AI Engine Status badge */}
        <div className="p-4 mx-4 mb-4 bg-[#172033] rounded-xl border border-[#1E293B]">
          <div className="flex items-center space-x-2 text-xs font-semibold text-[#22C55E] mb-1">
            <span className="w-2 h-2 rounded-full bg-[#22C55E] animate-pulse"></span>
            <span>Static Analysis + XAI Active</span>
          </div>
          <p className="text-[11px] text-slate-400">Engine: v1.0.0 (rule-based)</p>
        </div>

        {/* User Profile & Logout */}
        <div className="p-4 border-t border-[#1E293B] flex items-center justify-between">
          <div className="truncate">
            <p className="text-xs font-semibold text-white truncate">{user?.name || 'Developer'}</p>
            <p className="text-[11px] text-slate-400 truncate">{user?.email || 'user@btech.edu'}</p>
          </div>
          <button
            onClick={handleLogout}
            title="Logout"
            className="p-2 text-slate-400 hover:text-[#EF4444] hover:bg-[#172033] rounded-lg transition-colors"
          >
            <LogOut className="w-5 h-5" />
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 bg-[#111827] border-b border-[#1E293B] px-8 flex items-center justify-between">
          <div className="flex items-center space-x-3">
            <Cpu className="w-5 h-5 text-[#6366F1]" />
            <span className="text-sm font-medium text-slate-300">Supported: Python, Java, PHP</span>
          </div>
          <div className="flex items-center space-x-4">
            <span className="px-3 py-1 bg-[#172033] border border-[#1E293B] rounded-full text-xs text-[#06B6D4] font-medium">
              Role: {user?.role || 'Developer'}
            </span>
          </div>
        </header>

        <main className="flex-1 p-8 overflow-y-auto bg-[#0B1120]">
          <Outlet />
        </main>
      </div>
    </div>
  );
};
