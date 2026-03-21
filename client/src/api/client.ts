import type {
  CVE, ThreatActor, GeoEvent, GraphData, Campaign,
  TimelineEvent, UpdateLog, DashboardStats, HealthStatus, UpdateResult,
} from 'shared';

const BASE = '/api';

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${url}`, {
    headers: { 'Content-Type': 'application/json' },
    ...init,
  });
  if (!res.ok) {
    const text = await res.text().catch(() => 'Unknown error');
    throw new Error(`API ${res.status}: ${text}`);
  }
  return res.json();
}

// Stats
export const fetchStats = () => fetchJson<{ data: DashboardStats }>('/stats').then((r) => r.data);

// CVEs
export const fetchCVEs = (params?: Record<string, string>) => {
  const qs = params ? '?' + new URLSearchParams(params).toString() : '';
  return fetchJson<{ data: CVE[]; total: number }>(`/cves${qs}`);
};

export const fetchCVE = (id: string) =>
  fetchJson<{ data: CVE }>(`/cves/${encodeURIComponent(id)}`).then((r) => r.data);

// Actors
export const fetchActors = () => fetchJson<{ data: ThreatActor[] }>('/actors').then((r) => r.data);
export const fetchActor = (id: string) =>
  fetchJson<{ data: ThreatActor }>(`/actors/${encodeURIComponent(id)}`).then((r) => r.data);

// Graph (response is { nodes, links } directly)
export const fetchGraph = () => fetchJson<GraphData>('/graph');

// Geo
export const fetchGeoEvents = () => fetchJson<{ data: GeoEvent[] }>('/geo').then((r) => r.data);

// Timeline
export const fetchTimeline = (params?: Record<string, string>) => {
  const qs = params ? '?' + new URLSearchParams(params).toString() : '';
  return fetchJson<{ data: TimelineEvent[]; total: number }>(`/timeline${qs}`);
};

// Campaigns
export const fetchCampaigns = () => fetchJson<{ data: Campaign[] }>('/campaigns').then((r) => r.data);

// Update
export const triggerUpdate = () =>
  fetchJson<{ data: UpdateResult }>('/update', { method: 'POST' }).then((r) => r.data);

export const fetchUpdateStatus = () =>
  fetchJson<{ data: UpdateLog | null }>('/update/status').then((r) => r.data);

export const fetchUpdateHistory = () =>
  fetchJson<{ data: UpdateLog[] }>('/update/history').then((r) => r.data);

// Search
export const searchAll = (q: string) =>
  fetchJson<{ data: { cves: CVE[]; actors: ThreatActor[]; campaigns: Campaign[]; timeline: TimelineEvent[] }; total: number }>(`/search?q=${encodeURIComponent(q)}`);

// Import
export interface ImportParams {
  startDate: string;
  endDate: string;
  keyword?: string;
  vendor?: string;
  minCvss?: number;
  severity?: string;
  maxResults?: number;
}

export interface ImportResult {
  success: boolean;
  totalAvailable: number;
  fetched: number;
  inserted: number;
  error?: string;
}

export const importCVEs = (params: ImportParams) =>
  fetchJson<ImportResult>('/import', {
    method: 'POST',
    body: JSON.stringify(params),
  });

// Health
export const fetchHealth = () => fetchJson<HealthStatus>('/health');

// Analysis (BlastRadius framework)
export interface AnalysisReport {
  metrics: {
    totalNodes: number;
    totalLinks: number;
    avgDegree: number;
    maxDegree: { node: string; degree: number };
    components: number;
    density: number;
    nodeTypeDistribution: Record<string, number>;
    linkTypeDistribution: Record<string, number>;
  };
  risk: {
    totalRisk: number;
    riskByActor: Array<{ actorId: string; label: string; risk: number; reachableTargets: number }>;
    riskByCVE: Array<{ cveId: string; label: string; cvss: number; riskContribution: number; exploited: boolean }>;
    topAttackPaths: Array<{
      from: string; fromLabel: string; to: string; toLabel: string;
      distance: number; path: string[]; pathLabels: string[]; risk: number;
    }>;
  };
  centrality: {
    betweenness: Array<{ id: string; label: string; type: string; centrality: number }>;
    degree: Array<{ id: string; label: string; type: string; inDegree: number; outDegree: number; total: number }>;
    chokePoints: Array<{ id: string; label: string; type: string; score: number; reason: string }>;
  };
  defenseRecommendations: Array<{
    priority: number; nodeId: string; label: string; type: string;
    action: string; riskReduction: number; rationale: string;
  }>;
  methodology: {
    framework: string; semiring: string; decayFunction: string;
    decayAlpha: number; guarantees: string[];
  };
}

export interface BlastRadiusResult {
  source: string;
  sourceLabel: string;
  budget: number;
  reachableNodes: Array<{
    id: string; label: string; type: string;
    distance: number; depth: number; impact: number;
  }>;
  totalImpact: number;
  reachCount: number;
}

export const fetchAnalysis = (alpha = 0.5) =>
  fetchJson<{ data: AnalysisReport }>(`/analysis?alpha=${alpha}`).then(r => r.data);

export const fetchBlastRadius = (nodeId: string, budget = 3.0) =>
  fetchJson<{ data: BlastRadiusResult }>(`/analysis/blast-radius/${encodeURIComponent(nodeId)}?budget=${budget}`).then(r => r.data);
