'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { taskAPI } from '@/lib/api';
import { Shield, Target, CheckSquare, Loader, Zap, Microscope } from 'lucide-react';

export default function NewTaskPage() {
  const router = useRouter();
  const [target, setTarget] = useState('');
  const [selectedModules, setSelectedModules] = useState(['port_scan']);
  const [scanMode, setScanMode] = useState('simple'); // 'simple' or 'comprehensive'
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const availableModules = [
    {
      id: 'port_scan',
      name: 'Port Scan',
      description: 'Scan for open ports and services',
      supportsComprehensive: true, // Has 6 scan types in comprehensive mode
    },
    {
      id: 'http_header_scan',
      name: 'HTTP Header Scan',
      description: 'Analyze HTTP security headers and cookies',
      supportsComprehensive: false, // Same in both modes
    },
    {
      id: 'xss',
      name: 'XSS Testing',
      description: 'XSS vulnerability testing (Simple: Reflected + DOM XSS, Comprehensive: Stored XSS)',
      supportsComprehensive: true, // Comprehensive mode runs Stored XSS with form discovery
    },
    {
      id: 'sql_injection',
      name: 'SQL Injection',
      description: 'SQL injection testing (Simple: Error-based, Comprehensive: All techniques including blind SQLi)',
      supportsComprehensive: true, // Comprehensive mode runs all 4 techniques
    },
    { id: 'vulnerability', name: 'Vulnerability Scan', description: 'General vulnerability scanning (Coming Soon)', disabled: true },
    { id: 'csrf', name: 'CSRF Testing', description: 'Cross-site request forgery testing (Coming Soon)', disabled: true },
    { id: 'auth_bypass', name: 'Auth Bypass', description: 'Authentication bypass testing (Coming Soon)', disabled: true },
  ];

  // Check if any selected module supports comprehensive mode
  const hasComprehensiveSupport = selectedModules.some((moduleId) => {
    const module = availableModules.find((m) => m.id === moduleId);
    return module?.supportsComprehensive === true;
  });

  // Auto-switch to simple mode if no comprehensive support
  const handleModuleToggle = (moduleId) => {
    let newSelectedModules;
    if (selectedModules.includes(moduleId)) {
      newSelectedModules = selectedModules.filter((m) => m !== moduleId);
    } else {
      newSelectedModules = [...selectedModules, moduleId];
    }
    setSelectedModules(newSelectedModules);

    // Check if new selection supports comprehensive mode
    const hasSupport = newSelectedModules.some((id) => {
      const module = availableModules.find((m) => m.id === id);
      return module?.supportsComprehensive === true;
    });

    // Auto-switch to simple if no comprehensive support
    if (!hasSupport && scanMode === 'comprehensive') {
      setScanMode('simple');
    }
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError(null);

    if (!target.trim()) {
      setError('Please enter a target');
      return;
    }

    if (selectedModules.length === 0) {
      setError('Please select at least one module');
      return;
    }

    setLoading(true);

    try {
      const response = await taskAPI.createTask(target, selectedModules, scanMode);

      if (response.success) {
        // Redirect to task details page
        router.push(`/tasks/${response.task.id}`);
      } else {
        setError(response.error || 'Failed to create task');
      }
    } catch (err) {
      setError(err.response?.data?.error || err.message || 'Failed to create task');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="max-w-4xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
      {/* Header */}
      <div className="mb-8">
        <h1 className="text-3xl font-bold text-white mb-2">Create New Scan</h1>
        <p className="text-gray-400">Configure and start a security testing task</p>
      </div>

      <form onSubmit={handleSubmit} className="space-y-6">
        {/* Target Input */}
        <div className="bg-gray-800 rounded-lg p-6 border border-gray-700">
          <label className="flex items-center space-x-2 text-sm font-medium text-gray-300 mb-3">
            <Target className="h-4 w-4" />
            <span>Target</span>
          </label>
          <input
            type="text"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="e.g., scanme.nmap.org, 192.168.1.1, https://example.com"
            className="w-full px-4 py-3 bg-gray-900 border border-gray-700 rounded-lg text-white placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-red-500 focus:border-transparent"
          />
          <p className="mt-2 text-sm text-gray-500">
            Enter a URL, IP address, or domain name
          </p>
        </div>

        {/* Scan Mode Selection */}
        <div className="bg-gray-800 rounded-lg p-6 border border-gray-700">
          <label className="flex items-center space-x-2 text-sm font-medium text-gray-300 mb-4">
            <Zap className="h-4 w-4" />
            <span>Scan Mode</span>
          </label>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {/* Simple/Fast Scan Option */}
            <button
              type="button"
              onClick={() => setScanMode('simple')}
              className={`text-left p-5 rounded-lg border-2 transition-all ${
                scanMode === 'simple'
                  ? 'border-green-500 bg-green-500/10 ring-2 ring-green-500/20'
                  : 'border-gray-700 bg-gray-900 hover:border-gray-600'
              }`}
            >
              <div className="flex items-center justify-between mb-2">
                <div className="flex items-center space-x-2">
                  <Zap className={`h-5 w-5 ${scanMode === 'simple' ? 'text-green-500' : 'text-gray-400'}`} />
                  <span className="font-semibold text-white">Simple Scan</span>
                </div>
                {scanMode === 'simple' && (
                  <div className="h-3 w-3 rounded-full bg-green-500"></div>
                )}
              </div>
              <p className="text-sm text-gray-400 mb-2">Fast scans (Port: TCP connect, XSS: Reflected + DOM)</p>
              <div className="flex items-center space-x-4 text-xs">
                <span className="text-green-400 font-medium">⚡ 30-60 seconds</span>
                <span className="text-gray-500">• Quick results</span>
              </div>
            </button>

            {/* Comprehensive/Deep Scan Option */}
            <button
              type="button"
              onClick={() => hasComprehensiveSupport && setScanMode('comprehensive')}
              disabled={!hasComprehensiveSupport}
              className={`text-left p-5 rounded-lg border-2 transition-all ${
                !hasComprehensiveSupport
                  ? 'border-gray-700 bg-gray-900/50 opacity-50 cursor-not-allowed'
                  : scanMode === 'comprehensive'
                  ? 'border-purple-500 bg-purple-500/10 ring-2 ring-purple-500/20'
                  : 'border-gray-700 bg-gray-900 hover:border-gray-600'
              }`}
            >
              <div className="flex items-center justify-between mb-2">
                <div className="flex items-center space-x-2">
                  <Microscope className={`h-5 w-5 ${scanMode === 'comprehensive' ? 'text-purple-500' : 'text-gray-400'}`} />
                  <span className="font-semibold text-white">Comprehensive Scan</span>
                </div>
                {scanMode === 'comprehensive' && (
                  <div className="h-3 w-3 rounded-full bg-purple-500"></div>
                )}
              </div>
              <p className="text-sm text-gray-400 mb-2">Deep analysis (Port: 6 scan types, XSS: Stored XSS)</p>
              <div className="flex items-center space-x-4 text-xs">
                <span className="text-purple-400 font-medium">🔍 2-5 minutes</span>
                <span className="text-gray-500">• Thorough analysis</span>
              </div>
            </button>
          </div>

          {/* Info Box */}
          <div className={`mt-4 p-4 rounded-lg border ${
            scanMode === 'simple'
              ? 'bg-green-500/5 border-green-500/20'
              : 'bg-purple-500/5 border-purple-500/20'
          }`}>
            {scanMode === 'simple' ? (
              <div className="flex items-start space-x-3">
                <Zap className="h-5 w-5 text-green-500 flex-shrink-0 mt-0.5" />
                <div>
                  <p className="text-sm font-medium text-green-400 mb-1">Fast & Efficient</p>
                  <p className="text-xs text-gray-400">
                    Quick scan for rapid results. Perfect for routine monitoring and initial reconnaissance.
                  </p>
                </div>
              </div>
            ) : (
              <div className="flex items-start space-x-3">
                <Microscope className="h-5 w-5 text-purple-500 flex-shrink-0 mt-0.5" />
                <div>
                  <p className="text-sm font-medium text-purple-400 mb-1">Thorough & Detailed</p>
                  <p className="text-xs text-gray-400">
                    Deep analysis with multiple scan types. Available for Port Scan (6 types including version detection, OS fingerprinting) and XSS Testing (Stored XSS with form discovery and submission).
                  </p>
                </div>
              </div>
            )}
          </div>

          {/* Warning when comprehensive is disabled */}
          {!hasComprehensiveSupport && selectedModules.length > 0 && (
            <div className="mt-3 p-3 bg-yellow-900/20 border border-yellow-800/50 rounded-lg">
              <p className="text-xs text-yellow-400">
                ℹ️ Comprehensive mode is available for <strong>Port Scan</strong> and <strong>XSS Testing</strong>. Other modules use the same scan in both modes.
              </p>
            </div>
          )}
        </div>

        {/* Module Selection */}
        <div className="bg-gray-800 rounded-lg p-6 border border-gray-700">
          <label className="flex items-center space-x-2 text-sm font-medium text-gray-300 mb-4">
            <CheckSquare className="h-4 w-4" />
            <span>Security Modules</span>
          </label>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {availableModules.map((module) => (
              <button
                key={module.id}
                type="button"
                onClick={() => !module.disabled && handleModuleToggle(module.id)}
                disabled={module.disabled}
                className={`text-left p-4 rounded-lg border transition-colors ${
                  module.disabled
                    ? 'border-gray-700 bg-gray-900/50 opacity-50 cursor-not-allowed'
                    : selectedModules.includes(module.id)
                    ? 'border-red-500 bg-red-500/10'
                    : 'border-gray-700 bg-gray-900 hover:border-gray-600'
                }`}
              >
                <div className="flex items-center justify-between mb-1">
                  <span className="font-medium text-white">{module.name}</span>
                  {selectedModules.includes(module.id) && !module.disabled && (
                    <CheckSquare className="h-5 w-5 text-red-500" />
                  )}
                </div>
                <p className="text-sm text-gray-400">{module.description}</p>
              </button>
            ))}
          </div>
        </div>

        {/* Error Message */}
        {error && (
          <div className="bg-red-900/20 border border-red-800 rounded-lg p-4">
            <p className="text-red-400 text-sm">{error}</p>
          </div>
        )}

        {/* Submit Button */}
        <div className="flex items-center justify-between pt-4">
          <button
            type="button"
            onClick={() => router.back()}
            className="px-6 py-3 text-gray-400 hover:text-white transition-colors"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={loading}
            className="flex items-center space-x-2 px-6 py-3 bg-red-600 text-white rounded-lg hover:bg-red-700 transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
          >
            {loading ? (
              <>
                <Loader className="h-5 w-5 animate-spin" />
                <span>Creating...</span>
              </>
            ) : (
              <>
                <Shield className="h-5 w-5" />
                <span>Start Scan</span>
              </>
            )}
          </button>
        </div>
      </form>
    </div>
  );
}
