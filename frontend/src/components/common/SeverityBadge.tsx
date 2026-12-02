import React from 'react';

interface SeverityBadgeProps {
  severity: string;
  className?: string;
}

export const SeverityBadge: React.FC<SeverityBadgeProps> = ({ severity, className = '' }) => {
  const norm = severity.toLowerCase();

  let styles = 'bg-slate-800 text-slate-300 border-slate-700';
  if (norm === 'critical') {
    styles = 'bg-rose-950/80 text-rose-300 border-rose-600/50 shadow-sm shadow-rose-950';
  } else if (norm === 'high') {
    styles = 'bg-amber-950/80 text-amber-300 border-amber-600/50 shadow-sm shadow-amber-950';
  } else if (norm === 'medium') {
    styles = 'bg-cyan-950/80 text-cyan-300 border-cyan-600/50';
  } else if (norm === 'low') {
    styles = 'bg-blue-950/80 text-blue-300 border-blue-600/50';
  }

  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold uppercase tracking-wider border ${styles} ${className}`}
    >
      <span
        className={`w-1.5 h-1.5 rounded-full mr-1.5 ${
          norm === 'critical'
            ? 'bg-rose-400 animate-ping'
            : norm === 'high'
            ? 'bg-amber-400'
            : norm === 'medium'
            ? 'bg-cyan-400'
            : norm === 'low'
            ? 'bg-blue-400'
            : 'bg-slate-500'
        }`}
      />
      {severity}
    </span>
  );
};

