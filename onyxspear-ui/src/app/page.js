'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { taskAPI } from '@/lib/api';
import StatusBadge from '@/components/StatusBadge';
import { Shield, Activity, Clock, CheckCircle, XCircle, ArrowRight, Zap, Microscope } from 'lucide-react';

export default function Dashboard() {
  const [stats, setStats] = useState({
    total: 0,
    pending: 0,
    running: 0,
    completed: 0,
    failed: 0,
  });
  const [recentTasks, setRecentTasks] = useState([]);
  const [queueStatus, setQueueStatus] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetchDashboardData();
    const interval = setInterval(fetchDashboardData, 5000); // Refresh every 5 seconds
    return () => clearInterval(interval);
  }, []);

  const fetchDashboardData = async () => {
    try {
      // Fetch recent tasks
      const tasksData = await taskAPI.getAllTasks(1, 5);
      const tasks = Array.isArray(tasksData) ? tasksData : [];
      setRecentTasks(tasks);

      // Calculate stats
      const allTasks = await taskAPI.getAllTasks(1, 100);
      const tasksList = Array.isArray(allTasks) ? allTasks : [];

      setStats({
        total: tasksList.length,
        pending: tasksList.filter(t => t.status === 'pending').length,
        running: tasksList.filter(t => t.status === 'running').length,
        completed: tasksList.filter(t => t.status === 'completed').length,
        failed: tasksList.filter(t => t.status === 'failed').length,
      });

      // Fetch queue status
      const queue = await taskAPI.getQueueStatus();
      setQueueStatus(queue);

      setLoading(false);
    } catch (error) {
      console.error('Error fetching dashboard data:', error);
      setLoading(false);
    }
  };

  const statCards = [
    { label: 'Total Tasks', value: stats.total, icon: Shield, color: 'text-blue-500' },
    { label: 'Pending', value: stats.pending, icon: Clock, color: 'text-yellow-500' },
    { label: 'Running', value: stats.running, icon: Activity, color: 'text-blue-500' },
    { label: 'Completed', value: stats.completed, icon: CheckCircle, color: 'text-green-500' },
    { label: 'Failed', value: stats.failed, icon: XCircle, color: 'text-red-500' },
  ];

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
      {/* Header */}
      <div className="mb-8">
        <h1 className="text-3xl font-bold text-white mb-2">Dashboard</h1>
        <p className="text-gray-400">Monitor your security testing tasks</p>
      </div>

      {/* Stats Grid */}
      <div className="grid grid-cols-1 md:grid-cols-5 gap-4 mb-8">
        {statCards.map((stat) => {
          const Icon = stat.icon;
          return (
            <div
              key={stat.label}
              className="bg-gray-800 rounded-lg p-6 border border-gray-700 hover:border-gray-600 transition-colors"
            >
              <div className="flex items-center justify-between mb-2">
                <Icon className={`h-6 w-6 ${stat.color}`} />
              </div>
              <div className="text-3xl font-bold text-white mb-1">{stat.value}</div>
              <div className="text-sm text-gray-400">{stat.label}</div>
            </div>
          );
        })}
      </div>

      {/* Queue Status */}
      {queueStatus && (
        <div className="bg-gray-800 rounded-lg p-6 border border-gray-700 mb-8">
          <h2 className="text-lg font-semibold text-white mb-4">Queue Status</h2>
          <div className="flex items-center justify-between">
            <div>
              <div className="text-sm text-gray-400">Queue Length</div>
              <div className="text-2xl font-bold text-white">{queueStatus.queue_length || 0}</div>
            </div>
            <div>
              <div className="text-sm text-gray-400">Status</div>
              <div className="text-lg font-semibold">
                <span className={queueStatus.status === 'available' ? 'text-green-500' : 'text-red-500'}>
                  {queueStatus.status === 'available' ? 'Available' : 'Unavailable'}
                </span>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Recent Tasks */}
      <div className="bg-gray-800 rounded-lg border border-gray-700">
        <div className="px-6 py-4 border-b border-gray-700 flex items-center justify-between">
          <h2 className="text-lg font-semibold text-white">Recent Tasks</h2>
          <Link
            href="/tasks"
            className="text-sm text-blue-500 hover:text-blue-400 flex items-center space-x-1"
          >
            <span>View All</span>
            <ArrowRight className="h-4 w-4" />
          </Link>
        </div>

        {loading ? (
          <div className="px-6 py-12 text-center text-gray-400">Loading...</div>
        ) : recentTasks.length === 0 ? (
          <div className="px-6 py-12 text-center text-gray-400">
            <Shield className="h-12 w-12 mx-auto mb-4 text-gray-600" />
            <p>No tasks yet. Create your first scan!</p>
            <Link
              href="/tasks/new"
              className="inline-block mt-4 px-4 py-2 bg-red-600 text-white rounded-md hover:bg-red-700 transition-colors"
            >
              Create New Scan
            </Link>
          </div>
        ) : (
          <div className="divide-y divide-gray-700">
            {recentTasks.map((task) => (
              <Link
                key={task.id}
                href={`/tasks/${task.id}`}
                className="block px-6 py-4 hover:bg-gray-700/50 transition-colors"
              >
                <div className="flex items-center justify-between">
                  <div className="flex-1">
                    <div className="flex items-center space-x-3 mb-2">
                      <span className="text-white font-medium">#{task.id}</span>
                      <StatusBadge status={task.status} />
                      <span className="text-gray-400 text-sm">{task.target}</span>
                    </div>
                    <div className="flex items-center space-x-4 text-sm text-gray-400">
                      <div className="flex items-center space-x-2">
                        <span>Modules: {task.modules?.join(', ')}</span>
                        {task.metadata?.scan_mode && (
                          <span className={`inline-flex items-center space-x-1 px-2 py-0.5 rounded text-xs font-medium ${
                            task.metadata.scan_mode === 'comprehensive'
                              ? 'bg-purple-500/20 text-purple-400 border border-purple-500/30'
                              : 'bg-green-500/20 text-green-400 border border-green-500/30'
                          }`}>
                            {task.metadata.scan_mode === 'comprehensive' ? (
                              <>
                                <Microscope className="h-3 w-3" />
                                <span>Comprehensive</span>
                              </>
                            ) : (
                              <>
                                <Zap className="h-3 w-3" />
                                <span>Fast</span>
                              </>
                            )}
                          </span>
                        )}
                      </div>
                      {task.progress !== undefined && (
                        <span>Progress: {task.progress}%</span>
                      )}
                    </div>
                  </div>
                  <ArrowRight className="h-5 w-5 text-gray-500" />
                </div>
              </Link>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
