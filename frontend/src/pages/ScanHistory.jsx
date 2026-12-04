import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import api from '../services/api';
import { History, Search, FileCode, ArrowUpRight, Trash2 } from 'lucide-react';

export const ScanHistory = () => {
  const [scans, setScans] = useState([]);
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);

  const fetchScans = async () => {
    try {
      const res = await api.get('/scans');
      setScans(res.data);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchScans();
  }, []);

  const handleDelete = async (id) => {
    if (window.confirm('Are you sure you want to delete this scan record?')) {
      try {
        await api.delete(`/scans/${id}`);
        setScans(scans.filter(s => s.id !== id));
      } catch (e) {
        alert('Failed to delete scan.');
      }
    }
  };

  const filteredScans = scans.filter(s =>
    s.filename.toLowerCase().includes(search.toLowerCase()) ||
    s.programming_language.toLowerCase().includes(search.toLowerCase())
  );

  return (
    <div className="space-y-8">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">Scan History</h1>
          <p className="text-xs text-slate-400 mt-1">Review previous vulnerability assessment logs and reports</p>
        </div>
        <div className="relative w-72">
          <Search className="w-4 h-4 text-slate-500 absolute left-3.5 top-3.5" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by filename or language..."
            className="w-full bg-[#172033] border border-[#1E293B] rounded-xl px-4 py-2.5 pl-10 text-xs text-white focus:outline-none focus:border-[#6366F1]"
          />
        </div>
      </div>

      <div className="bg-[#172033] border border-[#1E293B] rounded-2xl p-6">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-[#1E293B] text-slate-400 text-xs uppercase">
                <th className="pb-3 font-semibold">Filename</th>
                <th className="pb-3 font-semibold">Language</th>
                <th className="pb-3 font-semibold">Findings</th>
                <th className="pb-3 font-semibold">Security Score</th>
                <th className="pb-3 font-semibold">Date</th>
                <th className="pb-3 font-semibold text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E293B]/50">
              {filteredScans.length > 0 ? (
                filteredScans.map((scan) => (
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
                      {new Date(scan.created_at).toLocaleString()}
                    </td>
                    <td className="py-4 text-right space-x-2">
                      <Link
                        to={`/scans/${scan.id}`}
                        className="px-3 py-1.5 bg-[#6366F1]/15 text-[#6366F1] hover:bg-[#6366F1] hover:text-white rounded-lg text-xs font-medium transition-all inline-flex items-center space-x-1"
                      >
                        <span>View</span>
                        <ArrowUpRight className="w-3.5 h-3.5" />
                      </Link>
                      <button
                        onClick={() => handleDelete(scan.id)}
                        className="p-1.5 text-slate-400 hover:text-[#EF4444] hover:bg-[#111827] rounded-lg transition-colors"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan="6" className="py-12 text-center text-slate-500 text-sm">
                    No scan history records found.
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
