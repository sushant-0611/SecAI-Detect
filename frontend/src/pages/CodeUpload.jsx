import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import api from '../services/api';
import { UploadCloud, FileCode, CheckCircle, AlertCircle, Cpu, ArrowRight } from 'lucide-react';

export const CodeUpload = () => {
  const [file, setFile] = useState(null);
  const [codeContent, setCodeContent] = useState('');
  const [filenameInput, setFilenameInput] = useState('');
  const [language, setLanguage] = useState('python');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const navigate = useNavigate();

  const handleFileChange = (e) => {
    const uploadedFile = e.target.files[0];
    if (uploadedFile) {
      setFile(uploadedFile);
      setFilenameInput(uploadedFile.name);
      const reader = new FileReader();
      reader.onload = (event) => {
        setCodeContent(event.target.result);
      };
      reader.readAsText(uploadedFile);
    }
  };

  const handleScan = async (e) => {
    e.preventDefault();
    if (!codeContent.trim()) {
      setError('Please upload a source code file or paste code snippet.');
      return;
    }

    setLoading(true);
    setError('');

    try {
      const formData = new FormData();
      const blob = new Blob([codeContent], { type: 'text/plain' });
      const fname = filenameInput || (language === 'python' ? 'script.py' : language === 'java' ? 'Main.java' : 'index.php');
      formData.append('file', blob, fname);
      formData.append('programming_language', language);

      const response = await api.post('/scans/upload', formData, {
        headers: { 'Content-Type': 'multipart/form-data' }
      });

      const scanId = response.data.id;
      navigate(`/scans/${scanId}`);
    } catch (err) {
      setError(err.response?.data?.detail || 'Scan analysis failed.');
      setLoading(false);
    }
  };

  return (
    <div className="max-w-4xl mx-auto space-y-8">
      <div>
        <h1 className="text-2xl font-bold text-white tracking-tight">Source Code Security Upload</h1>
        <p className="text-xs text-slate-400 mt-1">Upload Python, Java, or PHP source code for Hybrid AI & Static Analysis scan</p>
      </div>

      {error && (
        <div className="p-4 bg-[#EF4444]/15 border border-[#EF4444]/30 rounded-xl text-xs text-[#EF4444] flex items-center space-x-2">
          <AlertCircle className="w-5 h-5 flex-shrink-0" />
          <span>{error}</span>
        </div>
      )}

      <form onSubmit={handleScan} className="space-y-6">
        {/* Upload box */}
        <div className="bg-[#172033] border border-[#1E293B] rounded-2xl p-8 text-center relative hover:border-[#6366F1] transition-colors">
          <input
            type="file"
            onChange={handleFileChange}
            accept=".py,.java,.php"
            className="absolute inset-0 opacity-0 cursor-pointer w-full h-full"
          />
          <div className="flex flex-col items-center">
            <div className="p-4 bg-[#6366F1]/15 rounded-2xl text-[#6366F1] mb-4">
              <UploadCloud className="w-10 h-10" />
            </div>
            <h3 className="text-base font-bold text-white mb-1">Drag and drop source code file here</h3>
            <p className="text-xs text-slate-400 mb-4">Supports Python (.py), Java (.java), PHP (.php)</p>
            <span className="px-4 py-2 bg-[#111827] border border-[#1E293B] rounded-xl text-xs font-semibold text-[#06B6D4]">
              Browse Files
            </span>
          </div>
        </div>

        {/* Configuration row */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          <div>
            <label className="block text-xs font-semibold text-slate-300 mb-2">Filename</label>
            <input
              type="text"
              value={filenameInput}
              onChange={(e) => setFilenameInput(e.target.value)}
              placeholder="e.g. vulnerable_app.py"
              className="w-full bg-[#172033] border border-[#1E293B] rounded-xl px-4 py-3 text-sm text-white focus:outline-none focus:border-[#6366F1]"
            />
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-300 mb-2">Programming Language</label>
            <select
              value={language}
              onChange={(e) => setLanguage(e.target.value)}
              className="w-full bg-[#172033] border border-[#1E293B] rounded-xl px-4 py-3 text-sm text-white focus:outline-none focus:border-[#6366F1]"
            >
              <option value="python">Python (.py)</option>
              <option value="java">Java (.java)</option>
              <option value="php">PHP (.php)</option>
            </select>
          </div>
        </div>

        {/* Code Editor Paste Area */}
        <div className="bg-[#172033] border border-[#1E293B] rounded-2xl p-6">
          <label className="block text-xs font-semibold text-slate-300 mb-2">Or Paste Source Code Directly</label>
          <textarea
            rows={10}
            value={codeContent}
            onChange={(e) => setCodeContent(e.target.value)}
            placeholder="Paste code snippet here..."
            className="w-full bg-[#111827] border border-[#1E293B] rounded-xl p-4 font-mono text-xs text-slate-200 focus:outline-none focus:border-[#6366F1]"
          />
        </div>

        <button
          type="submit"
          disabled={loading}
          className="w-full py-4 bg-[#6366F1] hover:bg-[#5254D8] text-white font-semibold rounded-xl shadow-lg shadow-[#6366F1]/25 flex items-center justify-center space-x-2 transition-all disabled:opacity-50"
        >
          <Cpu className="w-5 h-5 animate-pulse" />
          <span>{loading ? 'Running Hybrid AI & Static Analysis...' : 'Initiate Security Scan'}</span>
          <ArrowRight className="w-5 h-5" />
        </button>
      </form>
    </div>
  );
};
