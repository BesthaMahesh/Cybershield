/**
 * CyberShield Enterprise Design System Formatters
 * Safe timestamp and string formatters that never display "Invalid Date" or empty placeholders.
 * All timestamps are parsed as ISO-8601 UTC and formatted in the user's local time zone.
 */

export function parseSafeDate(input: string | number | Date | null | undefined): Date | null {
  if (!input) return null;
  if (input instanceof Date) {
    return isNaN(input.getTime()) ? null : input;
  }

  if (typeof input === 'number') {
    const d = new Date(input);
    return isNaN(d.getTime()) ? null : d;
  }

  if (typeof input === 'string') {
    let str = input.trim();
    if (!str || str === 'N/A' || str === 'Invalid Date') return null;

    // Fix for SQLite / naive ISO timestamps lacking 'Z':
    // "2026-11-29T10:30:00" or "2026-11-29 10:30:00"
    if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?$/.test(str)) {
      str += 'Z';
    } else if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(\.\d+)?$/.test(str)) {
      str = str.replace(' ', 'T') + 'Z';
    }

    const d = new Date(str);
    if (isNaN(d.getTime())) return null;
    return d;
  }

  return null;
}

export function formatRelativeTime(input: string | number | Date | null | undefined): string {
  const d = parseSafeDate(input);
  if (!d) return 'N/A';

  const now = Date.now();
  const diffMs = now - d.getTime();
  const diffSec = Math.floor(diffMs / 1000);
  const diffMin = Math.floor(diffSec / 60);
  const diffHours = Math.floor(diffMin / 60);
  const diffDays = Math.floor(diffHours / 24);

  // If clock skew makes it slightly in future or within 45s
  if (diffSec < 45) return 'just now';
  if (diffSec < 90) return '1m ago';
  if (diffMin < 60) return `${diffMin}m ago`;
  if (diffHours < 24) return `${diffHours}h ago`;
  if (diffDays === 1) return 'yesterday';
  if (diffDays < 30) return `${diffDays}d ago`;

  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}

export function formatAbsoluteTime(input: string | number | Date | null | undefined): string {
  const d = parseSafeDate(input);
  if (!d) return 'N/A';

  return d.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    timeZoneName: 'short',
  });
}

export function formatTimestamp(input: string | number | Date | null | undefined): {
  relative: string;
  absolute: string;
} {
  return {
    relative: formatRelativeTime(input),
    absolute: formatAbsoluteTime(input),
  };
}

export function formatRiskScore(score: number | null | undefined): string {
  if (score === null || score === undefined || isNaN(score)) return 'N/A';
  const norm = score <= 10 && score > 0 ? Math.round(score * 10) : Math.round(score);
  return `${norm}/100`;
}

export function truncateText(text: string | null | undefined, maxLength: number = 40): string {
  if (!text) return 'N/A';
  if (text.length <= maxLength) return text;
  return `${text.substring(0, maxLength)}...`;
}
