import React from 'react';
import { LucideIcon } from 'lucide-react';

interface MetricCardProps {
  title: string;
  value: string | number;
  subtitle?: string;
  icon: LucideIcon;
  trend?: {
    value: string;
    isPositive?: boolean;
    isNeutral?: boolean;
  };
  accentColor?: 'cyan' | 'rose' | 'amber' | 'emerald' | 'purple' | 'blue';
}

export const MetricCard: React.FC<MetricCardProps> = ({
  title,
  value,
  subtitle,
  icon: Icon,
  trend,
  accentColor = 'cyan',
}) => {
  const colorMap = {
    cyan: 'text-cyan-400 bg-cyan-950/40 border-cyan-800/40',
    rose: 'text-rose-400 bg-rose-950/40 border-rose-800/40',
    amber: 'text-amber-400 bg-amber-950/40 border-amber-800/40',
    emerald: 'text-emerald-400 bg-emerald-950/40 border-emerald-800/40',
    purple: 'text-purple-400 bg-purple-950/40 border-purple-800/40',
    blue: 'text-blue-400 bg-blue-950/40 border-blue-800/40',
  };

  return (
    <div className="bg-slate-900/80 backdrop-blur border border-slate-800/80 hover:border-slate-700/80 transition-all rounded-xl p-5 shadow-lg relative overflow-hidden group">
      <div className="flex items-start justify-between">
        <div>
          <p className="text-xs font-semibold text-slate-400 uppercase tracking-wider">{title}</p>
          <h3 className="text-2xl font-bold text-white mt-1.5 tracking-tight group-hover:text-cyan-300 transition-colors">
            {value}
          </h3>
          {subtitle && <p className="text-xs text-slate-500 mt-1">{subtitle}</p>}
        </div>
        <div className={`p-3 rounded-lg border ${colorMap[accentColor]} transition-transform group-hover:scale-105`}>
          <Icon className="w-5 h-5" />
        </div>
      </div>

      {trend && (
        <div className="mt-4 flex items-center gap-1.5 text-xs font-medium">
          <span
            className={`px-1.5 py-0.5 rounded ${
              trend.isNeutral
                ? 'bg-slate-800 text-slate-300'
                : trend.isPositive
                ? 'bg-emerald-950 text-emerald-300'
                : 'bg-rose-950 text-rose-300'
            }`}
          >
            {trend.value}
          </span>
          <span className="text-slate-500">vs. baseline</span>
        </div>
      )}

      {/* Decorative gradient border bottom */}
      <div
        className={`absolute bottom-0 left-0 right-0 h-0.5 opacity-60 ${
          accentColor === 'rose'
            ? 'bg-gradient-to-r from-rose-500 to-transparent'
            : accentColor === 'amber'
            ? 'bg-gradient-to-r from-amber-500 to-transparent'
            : accentColor === 'emerald'
            ? 'bg-gradient-to-r from-emerald-500 to-transparent'
            : 'bg-gradient-to-r from-cyan-500 to-transparent'
        }`}
      />
    </div>
  );
};

