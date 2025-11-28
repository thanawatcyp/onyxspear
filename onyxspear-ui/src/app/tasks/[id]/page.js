'use client';

import { useEffect, useState } from 'react';
import { useParams, useRouter } from 'next/navigation';
import { taskAPI } from '@/lib/api';
import StatusBadge from '@/components/StatusBadge';
import SeverityBadge from '@/components/SeverityBadge';
import { ArrowLeft, RefreshCw, Target, Clock, CheckCircle, AlertTriangle } from 'lucide-react';
import Link from 'next/link';

export default function TaskDetailsPage() {
  const params = useParams();
  const router = useRouter();
  const taskId = params.id;

  const [task, setTask] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    if (taskId) {
      fetchTask();
      const interval = setInterval(fetchTask, 3000); // Auto-refresh every 3 seconds
      return () => clearInterval(interval);
    }
  }, [taskId]);

  const fetchTask = async () => {
    try {
      const data = await taskAPI.getTaskById(taskId);
      setTask(data);
      setLoading(false);
    } catch (err) {
      console.error('Error fetching task:', err);
      setError(err.response?.data?.error || err.message || 'Failed to fetch task');
      setLoading(false);
    }
  };

  const handleRefresh = () => {
    setLoading(true);
    fetchTask();
  };

  if (loading && !task) {
    return (
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        <div className="flex items-center justify-center h-64">
          <RefreshCw className="h-8 w-8 animate-spin text-gray-600" />
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        <div className="bg-red-900/20 border border-red-800 rounded-lg p-6 text-center">
          <AlertTriangle className="h-12 w-12 mx-auto mb-4 text-red-500" />
          <h2 className="text-xl font-semibold text-red-400 mb-2">Error Loading Task</h2>
          <p className="text-red-300 mb-4">{error}</p>
          <button
            onClick={() => router.push('/tasks')}
            className="px-4 py-2 bg-gray-800 text-white rounded-lg hover:bg-gray-700 transition-colors"
          >
            Back to Tasks
          </button>
        </div>
      </div>
    );
  }

  if (!task) {
    return null;
  }

  const severityCounts = {
    critical: task.results?.filter((r) => r.severity === 'critical').length || 0,
    high: task.results?.filter((r) => r.severity === 'high').length || 0,
    medium: task.results?.filter((r) => r.severity === 'medium').length || 0,
    low: task.results?.filter((r) => r.severity === 'low').length || 0,
    info: task.results?.filter((r) => r.severity === 'info').length || 0,
  };

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
      {/* Header */}
      <div className="mb-8">
        <Link
          href="/tasks"
          className="inline-flex items-center space-x-2 text-gray-400 hover:text-white mb-4 transition-colors"
        >
          <ArrowLeft className="h-4 w-4" />
          <span>Back to Tasks</span>
        </Link>

        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-3xl font-bold text-white mb-2">Task #{task.id}</h1>
            <p className="text-gray-400">View scan results and details</p>
          </div>
          <button
            onClick={handleRefresh}
            disabled={loading}
            className="flex items-center space-x-2 px-4 py-2 bg-gray-800 text-white rounded-lg border border-gray-700 hover:bg-gray-700 transition-colors disabled:opacity-50"
          >
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Task Info Card */}
      <div className="bg-gray-800 rounded-lg p-6 border border-gray-700 mb-6">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
          <div>
            <div className="flex items-center space-x-2 text-sm text-gray-400 mb-2">
              <Target className="h-4 w-4" />
              <span>Target</span>
            </div>
            <div className="text-lg font-semibold text-white">{task.target}</div>
            <div className="text-sm text-gray-500">{task.target_type}</div>
          </div>

          <div>
            <div className="text-sm text-gray-400 mb-2">Status</div>
            <StatusBadge status={task.status} />
          </div>

          <div>
            <div className="text-sm text-gray-400 mb-2">Progress</div>
            <div className="flex items-center space-x-2">
              <div className="flex-1 bg-gray-700 rounded-full h-2">
                <div
                  className={`h-2 rounded-full transition-all ${
                    task.status === 'completed'
                      ? 'bg-green-500'
                      : task.status === 'failed'
                      ? 'bg-red-500'
                      : task.status === 'running'
                      ? 'bg-blue-500 animate-pulse'
                      : 'bg-yellow-500'
                  }`}
                  style={{ width: `${task.progress || 0}%` }}
                />
              </div>
              <span className="text-sm font-medium text-white">{task.progress || 0}%</span>
            </div>
          </div>

          <div>
            <div className="flex items-center space-x-2 text-sm text-gray-400 mb-2">
              <Clock className="h-4 w-4" />
              <span>Created</span>
            </div>
            <div className="text-sm text-white">
              {new Date(task.created_at).toLocaleString()}
            </div>
          </div>
        </div>

        <div className="mt-4 pt-4 border-t border-gray-700">
          <div className="text-sm text-gray-400 mb-2">Modules</div>
          <div className="flex flex-wrap gap-2">
            {task.modules?.map((module) => (
              <span
                key={module}
                className="px-3 py-1 bg-gray-900 text-gray-300 rounded-full text-sm border border-gray-700"
              >
                {module}
              </span>
            ))}
          </div>
        </div>

        {task.error && (
          <div className="mt-4 pt-4 border-t border-gray-700">
            <div className="bg-red-900/20 border border-red-800 rounded-lg p-4">
              <div className="flex items-start space-x-2">
                <AlertTriangle className="h-5 w-5 text-red-500 mt-0.5" />
                <div>
                  <div className="text-sm font-medium text-red-400 mb-1">Error</div>
                  <div className="text-sm text-red-300">{task.error}</div>
                </div>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Severity Stats */}
      {task.results && task.results.length > 0 && (
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-4 mb-6">
          <div className="bg-gray-800 rounded-lg p-4 border border-red-900">
            <div className="text-2xl font-bold text-red-500">{severityCounts.critical}</div>
            <div className="text-sm text-gray-400">Critical</div>
          </div>
          <div className="bg-gray-800 rounded-lg p-4 border border-orange-900">
            <div className="text-2xl font-bold text-orange-500">{severityCounts.high}</div>
            <div className="text-sm text-gray-400">High</div>
          </div>
          <div className="bg-gray-800 rounded-lg p-4 border border-yellow-900">
            <div className="text-2xl font-bold text-yellow-500">{severityCounts.medium}</div>
            <div className="text-sm text-gray-400">Medium</div>
          </div>
          <div className="bg-gray-800 rounded-lg p-4 border border-blue-900">
            <div className="text-2xl font-bold text-blue-500">{severityCounts.low}</div>
            <div className="text-sm text-gray-400">Low</div>
          </div>
          <div className="bg-gray-800 rounded-lg p-4 border border-gray-700">
            <div className="text-2xl font-bold text-gray-400">{severityCounts.info}</div>
            <div className="text-sm text-gray-400">Info</div>
          </div>
        </div>
      )}

      {/* Results */}
      <div className="bg-gray-800 rounded-lg border border-gray-700">
        <div className="px-6 py-4 border-b border-gray-700">
          <h2 className="text-lg font-semibold text-white flex items-center space-x-2">
            <CheckCircle className="h-5 w-5" />
            <span>Scan Results ({task.results?.length || 0})</span>
          </h2>
        </div>

        {!task.results || task.results.length === 0 ? (
          <div className="px-6 py-12 text-center text-gray-400">
            {task.status === 'running' ? (
              <>
                <RefreshCw className="h-12 w-12 mx-auto mb-4 animate-spin text-gray-600" />
                <p>Scan in progress... Results will appear here</p>
              </>
            ) : task.status === 'pending' ? (
              <>
                <Clock className="h-12 w-12 mx-auto mb-4 text-gray-600" />
                <p>Task is pending... Scan will start soon</p>
              </>
            ) : (
              <p>No results found</p>
            )}
          </div>
        ) : (
          <div className="divide-y divide-gray-700">
            {task.results.map((result, index) => (
              <div key={index} className="px-6 py-4 hover:bg-gray-700/30 transition-colors">
                <div className="flex items-start justify-between mb-3">
                  <div className="flex-1">
                    <div className="flex items-center space-x-3 mb-2">
                      <SeverityBadge severity={result.severity} />
                      <span className="text-sm text-gray-500">{result.module}</span>
                    </div>
                    <h3 className="text-lg font-semibold text-white mb-2">{result.title}</h3>
                    <p className="text-gray-400 text-sm">{result.description}</p>
                  </div>
                </div>

                {result.evidence && Object.keys(result.evidence).length > 0 && (
                  <div className="mt-3 p-3 bg-gray-900 rounded-lg border border-gray-700">
                    <div className="text-xs font-medium text-gray-400 mb-2">Evidence</div>
                    <div className="space-y-2 text-sm">
                      {Object.entries(result.evidence).map(([key, value]) => {
                        // Handle arrays
                        if (Array.isArray(value)) {
                          return (
                            <div key={key} className="break-words">
                              <span className="text-gray-500 font-medium">{key}:</span>
                              <div className="ml-4 mt-1 text-gray-300">
                                {value.length === 0 ? (
                                  <span className="text-gray-500 italic">Empty</span>
                                ) : (
                                  <ul className="list-disc list-inside space-y-1">
                                    {value.map((item, idx) => (
                                      <li key={idx}>
                                        {typeof item === 'object' ? JSON.stringify(item, null, 2) : String(item)}
                                      </li>
                                    ))}
                                  </ul>
                                )}
                              </div>
                            </div>
                          );
                        }
                        // Handle objects
                        if (typeof value === 'object' && value !== null) {
                          return (
                            <div key={key} className="break-words">
                              <span className="text-gray-500 font-medium">{key}:</span>
                              <pre className="ml-4 mt-1 text-gray-300 text-xs overflow-x-auto bg-gray-800 p-2 rounded">
                                {JSON.stringify(value, null, 2)}
                              </pre>
                            </div>
                          );
                        }
                        // Handle primitives (string, number, boolean)
                        return (
                          <div key={key} className="break-words">
                            <span className="text-gray-500 font-medium">{key}:</span>{' '}
                            <span className="text-gray-300">{String(value)}</span>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}

                {result.remediation && (
                  <div className="mt-3 p-3 bg-blue-900/20 rounded-lg border border-blue-800">
                    <div className="text-xs font-medium text-blue-400 mb-1">Remediation</div>
                    <p className="text-sm text-blue-300">{result.remediation}</p>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
