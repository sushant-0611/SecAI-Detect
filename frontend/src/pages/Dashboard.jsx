import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import api from '../services/api';
import {
  ShieldAlert,
  ShieldCheck,
  FileCode,
  AlertTriangle,
  Activity,
  ArrowUpRight,
  Cpu
} from 'lucide-react';
import { ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip, PieChart, Pie, Cell } from 'recharts';

export const Dashboard = () => {
  const [summary, setSummary] = useState(null);
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const fetchData = async () => {
      try {
        const [sumRes, statRes] = await Promise.all([
          api.get('/dashboard/summary'),
          api.get('/dashboard/statistics')
        ]);
        setSummary(sumRes.data);
        setStats(statRes.data);
      } catch (e) {
        console.error(e);
      } finally {
        setLoading(false);
      }
    };
    fetchData();
  }, []);

  if (loading) {
    return (
      <div className="flex items-center justify-center h-96">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-[#6366F1]"></div>
      </div>
    );
  }

  const pieData = [
    { name: 'Critical', value: summary?.critical_findings || 0, color: '#EF4444' },
    { name: 'High', value: summary?.high_findings || 0, color: '#F59E0B' },
    { name: 'Medium', value: summary?.medium_findings || 0, color: '#06B6D4' },
    { name: 'Low', value: summary?.low_findings || 0, color: '#22C55E' },
  ];

  const langData = stats?.language_distribution
    ? Object.entries(stats.language_distribution).map(([lang, count]) => ({ lang: lang.toUpperCase(), count }))
    : [];

  const model = stats?.model_metrics;
  const formatPct = (value) => (value == null ? '—' : `${(value * 100).toFixed(1)}%`);
  const languageMetrics = model?.per_language ? Object.entries(model.per_language) : [];

  return (
    <div className="space-y-8">
      {/* Top Header banner */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">Security Dashboard</h1>
          <p className="text-xs text-slate-400 mt-1">Real-time vulnerability analytics and detection engine status</p>
        </div>
        <Link
          to="/upload"
          className="px-5 py-2.5 bg-[#6366F1] hover:bg-[#5254D8] text-white text-sm font-semibold rounded-xl shadow-lg shadow-[#6366F1]/25 flex items-center space-x-2 transition-all"
        >
          <FileCode className="w-4 h-4" />
          <span>New Code Scan</span>
        </Link>
      </div>

      {/* Stat Tiles */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
        <div className="bg-[#172033] border border-[#1E293B] rounded-2xl p-6">
          <div className="flex items-center justify-between mb-4">
            <span className="text-xs font-semibold text-slate-400">Total Scans</span>
            <div className="p-2.5 bg-[#6366F1]/15 rounded-xl text-[#6366F1]">
              <FileCode className="w-5 h-5" />
            </div>
          </div>
          <div className="text-3xl font-bold text-white">{summary?.total_scans || 0}</div>
          <p className="text-[11px] text-slate-400 mt-1">Files analyzed successfully</p>
        </div>

        <div className="bg-[#172033] border border-[#1E293B] rounded-2xl p-6">
          <div className="flex items-center justify-between mb-4">
            <span className="text-xs font-semibold text-slate-400">Total Vulnerabilities</span>
            <div className="p-2.5 bg-[#EF4444]/15 rounded-xl text-[#EF4444]">
              <ShieldAlert className="w-5 h-5" />
            </div>
          </div>
          <div className="text-3xl font-bold text-[#EF4444]">{summary?.total_vulnerabilities || 0}</div>
          <p className="text-[11px] text-slate-400 mt-1">Identified across all scans</p>
        </div>

        <div className="bg-[#172033] border border-[#1E293B] rounded-2xl p-6">
          <div className="flex items-center justify-between mb-4">
            <span className="text-xs font-semibold text-slate-400">Critical & High Risk</span>
            <div className="p-2.5 bg-[#F59E0B]/15 rounded-xl text-[#F59E0B]">
              <AlertTriangle className="w-5 h-5" />
            </div>
          </div>
          <div className="text-3xl font-bold text-[#F59E0B]">
            {(summary?.critical_findings || 0) + (summary?.high_findings || 0)}
          </div>
          <p className="text-[11px] text-slate-400 mt-1">Requires immediate remediation</p>
        </div>

        <div className="bg-[#172033] border border-[#1E293B] rounded-2xl p-6">
          <div className="flex items-center justify-between mb-4">
            <span className="text-xs font-semibold text-slate-400">Avg Security Score</span>
            <div className="p-2.5 bg-[#22C55E]/15 rounded-xl text-[#22C55E]">
              <ShieldCheck className="w-5 h-5" />
            </div>
          </div>
          <div className="text-3xl font-bold text-[#22C55E]">{summary?.average_security_score || 100}%</div>
          <p className="text-[11px] text-slate-400 mt-1">Calculated health index</p>
        </div>
      </div>

      {/* Charts Section */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-8">
        {/* Severity Distribution */}
        <div className="bg-[#172033] border border-[#1E293B] rounded-2xl p-6">
          <h3 className="text-base font-bold text-white mb-6">Vulnerability Severity Distribution</h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={pieData}>
                <XAxis dataKey="name" stroke="#64748B" fontSize={12} />
                <YAxis stroke="#64748B" fontSize={12} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#111827', borderColor: '#1E293B', borderRadius: '12px' }}
                />
                <Bar dataKey="value" fill="#6366F1" radius={[8, 8, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Language Statistics */}
        <div className="bg-[#172033] border border-[#1E293B] rounded-2xl p-6">
          <h3 className="text-base font-bold text-white mb-6">Scans by Programming Language</h3>
          <div className="h-64">
            {langData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={langData}>
                  <XAxis dataKey="lang" stroke="#64748B" fontSize={12} />
                  <YAxis stroke="#64748B" fontSize={12} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#111827', borderColor: '#1E293B', borderRadius: '12px' }}
                  />
                  <Bar dataKey="count" fill="#06B6D4" radius={[8, 8, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex flex-col items-center justify-center h-full text-slate-500 text-sm">
                <FileCode className="w-8 h-8 mb-2 opacity-40" />
                <span>No scan language data available yet.</span>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Trained Model Performance */}
      {model && (
        <div className="bg-[#172033] border border-[#1E293B] rounded-2xl p-6">
          <div className="flex flex-wrap items-center justify-between gap-3 mb-6">
            <div className="flex items-center space-x-3">
              <div className="p-2.5 bg-[#06B6D4]/15 rounded-xl text-[#06B6D4]">
                <Cpu className="w-5 h-5" />
              </div>
              <div>
                <h3 className="text-base font-bold text-white">Trained Detection Model</h3>
                <p className="text-xs text-slate-400">
                  {model.model_name} v{model.model_version} · {model.detection_engine}
                </p>
              </div>
            </div>
            <span className={`px-3 py-1 rounded-full text-xs font-semibold ${
              model.available ? 'bg-[#22C55E]/15 text-[#22C55E]' : 'bg-[#EF4444]/15 text-[#EF4444]'
            }`}>
              {model.available ? 'Active' : 'Model unavailable'}
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-5">
            <div className="bg-[#111827] border border-[#1E293B] rounded-xl p-4">
              <p className="text-[11px] text-slate-400 font-semibold">Mean ROC AUC (grouped CV)</p>
              <p className="text-2xl font-bold text-white mt-1">{model.mean_roc_auc != null ? model.mean_roc_auc.toFixed(3) : '—'}</p>
            </div>
            <div className="bg-[#111827] border border-[#1E293B] rounded-xl p-4">
              <p className="text-[11px] text-slate-400 font-semibold">CWE Attribution Accuracy</p>
              <p className="text-2xl font-bold text-white mt-1">{formatPct(model.cwe_attribution_accuracy)}</p>
            </div>
            <div className="bg-[#111827] border border-[#1E293B] rounded-xl p-4">
              <p className="text-[11px] text-slate-400 font-semibold">Supported Languages / CWEs</p>
              <p className="text-2xl font-bold text-white mt-1">
                {(model.supported_languages || []).length} / {model.detection_categories}
              </p>
            </div>
          </div>

          {languageMetrics.length > 0 && (
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
              {languageMetrics.map(([language, values]) => (
                <div key={language} className="flex items-center justify-between bg-[#111827]/60 border border-[#1E293B] rounded-xl px-4 py-3">
                  <span className="text-xs uppercase font-semibold text-[#06B6D4]">{language}</span>
                  <span className="text-xs text-slate-400">
                    AUC <span className="text-white font-semibold">{values.mean_roc_auc != null ? values.mean_roc_auc.toFixed(3) : '—'}</span>
                    {' · '}
                    Attr. <span className="text-white font-semibold">{formatPct(values.cwe_attribution_accuracy)}</span>
                  </span>
                </div>
              ))}
            </div>
          )}

          <p className="text-[11px] text-slate-500 mt-4">{model.evaluation_protocol}. Scores validate rule findings; they are not a stand-alone detector.</p>
        </div>
      )}

      {/* Recent Scans Table */}
      <div className="bg-[#172033] border border-[#1E293B] rounded-2xl p-6">
        <div className="flex items-center justify-between mb-6">
          <h3 className="text-base font-bold text-white">Recent Security Scans</h3>
          <Link to="/history" className="text-xs font-semibold text-[#6366F1] hover:underline flex items-center space-x-1">
            <span>View All Scans</span>
            <ArrowUpRight className="w-4 h-4" />
          </Link>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-[#1E293B] text-slate-400 text-xs uppercase">
                <th className="pb-3 font-semibold">Filename</th>
                <th className="pb-3 font-semibold">Language</th>
                <th className="pb-3 font-semibold">Findings</th>
                <th className="pb-3 font-semibold">Security Score</th>
                <th className="pb-3 font-semibold">Date</th>
                <th className="pb-3 font-semibold text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E293B]/50">
              {stats?.recent_scans && stats.recent_scans.length > 0 ? (
                stats.recent_scans.map((scan) => (
                  <tr key={scan.id} className="hover:bg-[#111827]/50">
                    <td className="py-4 font-medium text-white">{scan.filename}</td>
                    <td className="py-4 uppercase text-xs text-[#06B6D4] font-semibold">{scan.programming_language}</td>
                    <td className="py-4">
                      <span className={`px-2.5 py-1 rounded-full text-xs font-semibold ${
                        scan.total_findings > 0 ? 'bg-[#EF4444]/15 text-[#EF4444]' : 'bg-[#22C55E]/15 text-[#22C55E]'
                      }`}>
                        {scan.total_findings} findings
                      </span>
                    </td>
                    <td className="py-4 font-semibold text-white">{scan.security_score}%</td>
                    <td className="py-4 text-xs text-slate-400">
                      {new Date(scan.created_at).toLocaleDateString()}
                    </td>
                    <td className="py-4 text-right">
                      <Link
                        to={`/scans/${scan.id}`}
                        className="px-3 py-1.5 bg-[#6366F1]/15 text-[#6366F1] hover:bg-[#6366F1] hover:text-white rounded-lg text-xs font-medium transition-all"
                      >
                        View Results
                      </Link>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan="6" className="py-8 text-center text-slate-500 text-sm">
                    No scans performed yet. Upload a source code file to begin!
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
