import { AlertTriangle, AlertCircle, Info, CheckCircle } from 'lucide-react';

export default function SeverityBadge({ severity }) {
  const severityConfig = {
    critical: {
      icon: AlertTriangle,
      label: 'Critical',
      bgColor: 'bg-red-100',
      textColor: 'text-red-800',
      iconColor: 'text-red-600',
    },
    high: {
      icon: AlertTriangle,
      label: 'High',
      bgColor: 'bg-orange-100',
      textColor: 'text-orange-800',
      iconColor: 'text-orange-600',
    },
    medium: {
      icon: AlertCircle,
      label: 'Medium',
      bgColor: 'bg-yellow-100',
      textColor: 'text-yellow-800',
      iconColor: 'text-yellow-600',
    },
    low: {
      icon: Info,
      label: 'Low',
      bgColor: 'bg-blue-100',
      textColor: 'text-blue-800',
      iconColor: 'text-blue-600',
    },
    info: {
      icon: CheckCircle,
      label: 'Info',
      bgColor: 'bg-gray-100',
      textColor: 'text-gray-800',
      iconColor: 'text-gray-600',
    },
  };

  const config = severityConfig[severity] || severityConfig.info;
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
