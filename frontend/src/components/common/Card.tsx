import React from 'react';

interface CardProps {
  children: React.ReactNode;
  className?: string;
  title?: React.ReactNode;
  subtitle?: React.ReactNode;
  actions?: React.ReactNode;
  footer?: React.ReactNode;
  onClick?: () => void;
  hoverable?: boolean;
}

export const Card: React.FC<CardProps> = ({
  children,
  className = '',
  title,
  subtitle,
  actions,
  footer,
  onClick,
  hoverable = false,
}) => {
  return (
    <div
      onClick={onClick}
      className={`bg-[#0d131f] border border-[#1a2333] rounded-xl p-5 shadow-sm transition-all duration-200 ${
        hoverable ? 'hover:border-[#2d3a52] hover:bg-[#101726] cursor-pointer' : ''
      } ${className}`}
    >
      {(title || subtitle || actions) && (
        <div className="flex items-start justify-between gap-4 mb-4 pb-3 border-b border-[#172133]">
          <div>
            {typeof title === 'string' ? (
              <h3 className="text-sm font-semibold text-white tracking-wide">{title}</h3>
            ) : (
              title
            )}
            {subtitle && (
              <p className="text-xs text-slate-400 mt-0.5 leading-relaxed">{subtitle}</p>
            )}
          </div>
          {actions && <div className="flex items-center gap-2 shrink-0">{actions}</div>}
        </div>
      )}
      <div className="text-slate-200">{children}</div>
      {footer && (
        <div className="mt-4 pt-3 border-t border-[#172133] text-xs text-slate-400 flex items-center justify-between">
          {footer}
        </div>
      )}
    </div>
  );
};
