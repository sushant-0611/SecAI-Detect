import React, { useEffect, useState } from 'react';
import api, { generateAndDownloadReport } from '../services/api';
import { FileText, Download, ShieldCheck } from 'lucide-react';

export const Reports = () => {
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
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
    fetchScans();
  }, []);

  const handleDownloadReport = async (scanId) => {
    try {
      await generateAndDownloadReport(scanId);
    } catch (e) {
      alert('Failed to generate PDF report.');
    }
  };

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-bold text-white tracking-tight">Security PDF Reports</h1>
        <p className="text-xs text-slate-400 mt-1">Download professional ReportLab PDF security assessment reports for completed scans</p>
      </div>

      <div className="bg-[#172033] border border-[#1E293B] rounded-2xl p-6">
        <div className="space-y-4">
          {scans.length > 0 ? (
            scans.map((scan) => (
              <div key={scan.id} className="bg-[#111827] border border-[#1E293B] rounded-xl p-5 flex items-center justify-between">
                <div className="flex items-center space-x-4">
                  <div className="p-3 bg-[#6366F1]/15 rounded-xl text-[#6366F1]">
                    <FileText className="w-6 h-6" />
                  </div>
                  <div>
                    <h4 className="text-sm font-bold text-white">{scan.filename} Report</h4>
                    <p className="text-xs text-slate-400 mt-0.5">
                      Language: {scan.programming_language.toUpperCase()} | Findings: {scan.total_findings} | Score: {scan.security_score}%
                    </p>
                  </div>
                </div>
                <button
                  onClick={() => handleDownloadReport(scan.id)}
                  className="px-4 py-2 bg-[#6366F1] hover:bg-[#5254D8] text-white text-xs font-semibold rounded-xl shadow-lg shadow-[#6366F1]/25 flex items-center space-x-2 transition-all"
                >
                  <Download className="w-4 h-4" />
                  <span>Download PDF</span>
                </button>
              </div>
            ))
          ) : (
            <div className="text-center py-12 text-slate-500 text-sm">
              No scans available for report generation.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
