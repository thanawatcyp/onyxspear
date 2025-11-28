import { Clock, Play, CheckCircle, XCircle, Ban } from 'lucide-react';

export default function StatusBadge({ status }) {
  const statusConfig = {
    pending: {
      icon: Clock,
      label: 'Pending',
      bgColor: 'bg-yellow-100',
      textColor: 'text-yellow-800',
      iconColor: 'text-yellow-600',
    },
    running: {
      icon: Play,
      label: 'Running',
      bgColor: 'bg-blue-100',
      textColor: 'text-blue-800',
      iconColor: 'text-blue-600',
    },
    completed: {
      icon: CheckCircle,
      label: 'Completed',
      bgColor: 'bg-green-100',
      textColor: 'text-green-800',
      iconColor: 'text-green-600',
    },
    failed: {
      icon: XCircle,
      label: 'Failed',
      bgColor: 'bg-red-100',
      textColor: 'text-red-800',
      iconColor: 'text-red-600',
    },
    cancelled: {
      icon: Ban,
      label: 'Cancelled',
      bgColor: 'bg-gray-100',
      textColor: 'text-gray-800',
      iconColor: 'text-gray-600',
    },
  };

  const config = statusConfig[status] || statusConfig.pending;
  const Icon = config.icon;

  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium ${config.bgColor} ${config.textColor}`}
    >
      <Icon className={`mr-1 h-3 w-3 ${config.iconColor}`} />
      {config.label}
    </span>
  );
}
