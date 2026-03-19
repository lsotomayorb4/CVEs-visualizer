import type { Severity, SeverityLower } from 'shared';

export const severityColor = (s: Severity | SeverityLower | string): string => {
  const map: Record<string, string> = {
    CRITICAL: '#ef4444',
    HIGH: '#f97316',
    MEDIUM: '#eab308',
    LOW: '#22c55e',
    critical: '#ef4444',
    high: '#f97316',
    medium: '#eab308',
    low: '#22c55e',
  };
  return map[s] || '#6b7280';
};

export const severityBg = (s: string): string => {
  const map: Record<string, string> = {
    CRITICAL: 'badge-critical',
    HIGH: 'badge-high',
    MEDIUM: 'badge-medium',
    LOW: 'badge-low',
    critical: 'badge-critical',
    high: 'badge-high',
    medium: 'badge-medium',
    low: 'badge-low',
  };
  return map[s] || '';
};

export const nodeTypeIcon: Record<string, string> = {
  actor: '☠',
  cve: '⚠',
  attack: '⚡',
  target: '◎',
  campaign: '⬡',
};

export const nodeTypeColor: Record<string, string> = {
  actor: '#ef4444',
  cve: '#f97316',
  attack: '#eab308',
  target: '#3b82f6',
  campaign: '#a855f7',
};
