import type { Severity, SeverityLower } from './types.js';

export const SEVERITY_COLORS: Record<Severity, string> = {
  CRITICAL: '#ef4444',
  HIGH: '#f97316',
  MEDIUM: '#eab308',
  LOW: '#22c55e',
};

export const SEVERITY_COLORS_LOWER: Record<SeverityLower, string> = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#eab308',
  low: '#22c55e',
};

export const NODE_ICONS: Record<string, string> = {
  actor: '☠',
  cve: '⚠',
  attack: '⚡',
  target: '◎',
  campaign: '⬡',
};

export const NODE_COLORS: Record<string, string> = {
  actor: '#ef4444',
  cve: '#f97316',
  attack: '#eab308',
  target: '#3b82f6',
  campaign: '#a855f7',
};

export const LINK_COLORS: Record<string, string> = {
  exploits: '#ef4444',
  uses: '#f97316',
  targets: '#3b82f6',
  includes: '#22c55e',
  affects: '#eab308',
};

export const CVSS_SEVERITY = (cvss: number): Severity => {
  if (cvss >= 9.0) return 'CRITICAL';
  if (cvss >= 7.0) return 'HIGH';
  if (cvss >= 4.0) return 'MEDIUM';
  return 'LOW';
};

export const GEO_CATEGORIES = [
  'conflict',
  'hacktivism',
  'espionage',
  'supply_chain',
  'critical_infra',
  'data_breach',
  'ransomware',
  'law_enforcement',
] as const;

export const EVENT_CATEGORIES = [
  'vulnerability',
  'incident',
  'campaign',
  '0-day',
  'supply_chain',
  'patch',
  'conflict',
  'law_enforcement',
  'data_breach',
  'ransomware',
] as const;

export const API_BASE = '/api';
