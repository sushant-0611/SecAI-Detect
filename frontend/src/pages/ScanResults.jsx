import React, { useEffect, useState } from 'react';
import { useParams, Link } from 'react-router-dom';
import api, { generateAndDownloadReport } from '../services/api';
import { ShieldAlert, ShieldCheck, FileText, ArrowLeft, CheckCircle, AlertTriangle } from 'lucide-react';

export const ScanResults = () => {
  const { scanId } = useParams();
  const [scan, setScan] = useState(null);
  const [loading, setLoading] = useState(true);
  const [generatingReport, setGeneratingReport] = useState(false);

  useEffect(() => {
    const fetchScan = async () => {
      try {
        const res = await api.get(`/scans/${scanId}`);
        setScan(res.data);
      } catch (e) {
        console.error(e);
      } finally {
        setLoading(false);
      }
    };
    fetchScan();
  }, [scanId]);

  const handleGenerateReport = async () => {
    setGeneratingReport(true);
    try {
      await generateAndDownloadReport(scanId);
    } catch (e) {
      alert('Failed to generate PDF report.');
    } finally {
      setGeneratingReport(false);
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-96">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-[#6366F1]"></div>
      </div>
    );
  }

  if (!scan) {
    return (
      <div className="text-center py-20 text-slate-400">
        <h2 className="text-xl font-bold text-white mb-2">Scan Not Found</h2>
        <Link to="/dashboard" className="text-[#6366F1] hover:underline">Return to Dashboard</Link>
      </div>
    );
  }

  return (
    <div className="space-y-8">
      <div className="flex items-center justify-between">
        <div className="flex items-center space-x-4">
          <Link to="/dashboard" className="p-2 bg-[#172033] hover:bg-[#1E293B] rounded-xl text-slate-300">
            <ArrowLeft className="w-5 h-5" />
          </Link>
          <div>
            <h1 className="text-2xl font-bold text-white tracking-tight">Scan Results: {scan.filename}</h1>
            <p className="text-xs text-slate-400 mt-1">Language: {scan.programming_language.toUpperCase()} | Duration: {scan.scan_duration}s</p>
          </div>
        </div>

        <button
          onClick={handleGenerateReport}
          disabled={generatingReport}
          className="px-5 py-2.5 bg-[#6366F1] hover:bg-[#5254D8] text-white text-sm font-semibold rounded-xl shadow-lg shadow-[#6366F1]/25 flex items-center space-x-2 transition-all disabled:opacity-50"
        >
          <FileText className="w-4 h-4" />
          <span>{generatingReport ? 'Generating PDF...' : 'Download PDF Report'}</span>
        </button>
      </div>

      {/* Summary Banner */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
        <div className="bg-[#172033] border border-[#1E293B] rounded-2xl p-6">
          <span className="text-xs font-semibold text-slate-400">Security Score</span>
          <div className="text-3xl font-bold text-[#22C55E] mt-2">{scan.security_score}%</div>
        </div>
        <div className="bg-[#172033] border border-[#1E293B] rounded-2xl p-6">
          <span className="text-xs font-semibold text-slate-400">Total Vulnerabilities</span>
          <div className="text-3xl font-bold text-[#EF4444] mt-2">{scan.total_findings}</div>
        </div>
        <div className="bg-[#172033] border border-[#1E293B] rounded-2xl p-6">
          <span className="text-xs font-semibold text-slate-400">Critical & High</span>
          <div className="text-3xl font-bold text-[#F59E0B] mt-2">
            {(scan.severity_summary?.critical || 0) + (scan.severity_summary?.high || 0)}
          </div>
        </div>
        <div className="bg-[#172033] border border-[#1E293B] rounded-2xl p-6">
          <span className="text-xs font-semibold text-slate-400">Status</span>
          <div className="text-xl font-bold text-[#22C55E] mt-2 uppercase">{scan.status}</div>
        </div>
      </div>

      {/* Findings List */}
      <div className="bg-[#172033] border border-[#1E293B] rounded-2xl p-6 space-y-6">
        <h3 className="text-lg font-bold text-white">Detected Vulnerabilities & Explanations</h3>

        {scan.findings && scan.findings.length > 0 ? (
          <div className="space-y-4">
            {scan.findings.map((f, idx) => (
              <div key={f.id} className="bg-[#111827] border border-[#1E293B] rounded-xl p-6 space-y-4">
                <div className="flex items-center justify-between">
                  <div className="flex items-center space-x-3">
                    <span className="text-sm font-bold text-slate-400">#{idx + 1}</span>
                    <h4 className="text-base font-bold text-white">{f.vulnerability_name}</h4>
                    <span className="px-3 py-1 bg-[#6366F1]/15 text-[#6366F1] rounded-full text-xs font-semibold">
                      {f.cwe_id}
                    </span>
                  </div>
                  <span className={`px-3 py-1 rounded-full text-xs font-bold uppercase ${
                    f.severity === 'Critical' ? 'bg-[#EF4444]/15 text-[#EF4444]' :
                    f.severity === 'High' ? 'bg-[#F59E0B]/15 text-[#F59E0B]' : 'bg-[#06B6D4]/15 text-[#06B6D4]'
                  }`}>
                    {f.severity}
                  </span>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs text-slate-300">
                  <div>
                    <p className="text-slate-400 mb-1 font-semibold">Affected File & Line:</p>
                    <p className="font-mono text-white">{f.file_path} (Line {f.start_line})</p>
                  </div>
                  <div>
                    <p className="text-slate-400 mb-1 font-semibold">Detection Method & Confidence:</p>
                    <p className="text-[#06B6D4] font-semibold">{f.detection_method} ({f.ai_confidence * 100}% rule confidence)</p>
                    {f.ml_probability != null && (
                      <p className="text-[#22C55E] font-semibold mt-1">
                        ML detector: {(f.ml_probability * 100).toFixed(1)}% match for {f.ml_label}
                      </p>
                    )}
                  </div>
                </div>

                <div>
                  <p className="text-xs text-slate-400 mb-1 font-semibold">Vulnerable Code Snippet:</p>
                  <pre className="bg-[#0B1120] border border-[#1E293B] p-3 rounded-xl font-mono text-xs text-[#EF4444] overflow-x-auto">
                    {f.vulnerable_code}
                  </pre>
                </div>

                <div>
                  <p className="text-xs text-slate-400 mb-1 font-semibold">Technical Explanation:</p>
                  <p className="text-xs text-slate-300 leading-relaxed">{f.technical_explanation}</p>
                </div>

                {f.explanation && (
                  <div className="p-4 bg-[#172033] border border-[#1E293B] rounded-xl space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="text-xs font-bold text-[#6366F1]">Explainable Model Attribution:</p>
                      <span className="text-[11px] text-slate-400">
                        {f.explanation.model_name} v{f.explanation.model_version}
                        {f.explanation.model_confidence != null && (
                          <> · {(f.explanation.model_confidence * 100).toFixed(1)}% model confidence</>
                        )}
                      </span>
                    </div>
                    <p className="text-xs text-slate-300">{f.explanation.explanation_summary}</p>
                    <div className="flex flex-wrap gap-2 pt-1">
                      {f.explanation.important_tokens.map((tok, i) => (
                        <span key={i} className="px-2 py-1 bg-[#6366F1]/15 text-[#6366F1] rounded text-[11px] font-mono">
                          {tok}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                <div className="p-4 bg-[#22C55E]/10 border border-[#22C55E]/20 rounded-xl">
                  <p className="text-xs font-bold text-[#22C55E] mb-1">Recommended Secure Solution:</p>
                  <p className="text-xs text-slate-200">{f.suggested_fix}</p>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="text-center py-12 text-slate-400">
            <CheckCircle className="w-10 h-10 text-[#22C55E] mx-auto mb-3" />
            <p className="text-sm font-semibold text-white">No vulnerabilities found in this file!</p>
          </div>
        )}
      </div>
    </div>
  );
};
