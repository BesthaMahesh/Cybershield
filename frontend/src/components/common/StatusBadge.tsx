import React from 'react';

interface StatusBadgeProps {
  status: string;
  className?: string;
}

export const StatusBadge: React.FC<StatusBadgeProps> = ({ status, className = '' }) => {
  const norm = status.toLowerCase();

  let styles = 'bg-slate-800 text-slate-300 border-slate-700';
  if (norm === 'new') {
    styles = 'bg-slate-800 text-slate-300 border-slate-700 font-semibold';
  } else if (norm.includes('investigat')) {
    styles = 'bg-indigo-950/80 text-indigo-300 border-indigo-500/50';
  } else if (norm.includes('contain') || norm.includes('approval') || norm.includes('waiting')) {
    styles = 'bg-amber-950/80 text-amber-300 border-amber-500/50';
  } else if (norm.includes('recover')) {
    styles = 'bg-purple-950/80 text-purple-300 border-purple-500/50';
  } else if (norm.includes('resolv') || norm.includes('complet')) {
    styles = 'bg-emerald-950/80 text-emerald-300 border-emerald-500/50';
  } else if (norm.includes('reject') || norm.includes('fail')) {
    styles = 'bg-rose-950/80 text-rose-300 border-rose-500/50';
  }

  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium border ${styles} ${className}`}
    >
      {status}
    </span>
  );
};

