// ── Severity types ──────────────────────────────────────────
export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type SeverityLower = 'critical' | 'high' | 'medium' | 'low';
export type AttackVector = 'Network' | 'Local' | 'Physical' | 'Adjacent';

export type EventCategory =
  | 'vulnerability'
  | 'incident'
  | 'campaign'
  | '0-day'
  | 'supply_chain'
  | 'patch'
  | 'conflict'
  | 'law_enforcement'
  | 'data_breach'
  | 'ransomware';

export type GeoCategory =
  | 'conflict'
  | 'hacktivism'
  | 'espionage'
  | 'supply_chain'
  | 'critical_infra'
  | 'data_breach'
  | 'ransomware'
  | 'law_enforcement';

export type LinkType = 'exploits' | 'uses' | 'targets' | 'includes' | 'affects';
export type DataSource = 'nvd' | 'cisa' | 'claude' | 'manual' | 'mitre';

// ── CVE ─────────────────────────────────────────────────────
export interface CVE {
  id: string;
  cvss: number;
  severity: Severity;
  product: string;
  vendor: string;
  description: string;
  exploitedInWild: boolean;
  patchAvailable: boolean;
  datePublished: string;
  dateAdded: string;
  attackVector: AttackVector;
  cweId: string | null;
  references: string[];
  source: DataSource;
}

// ── Threat Actor ────────────────────────────────────────────
export interface ThreatActor {
  id: string;
  label: string;
  origin: string;
  lat: number;
  lng: number;
  color: string;
  ttps: string[];
  description: string;
  active: boolean;
  lastSeen: string;
  source: string;
  dateAdded: string;
}

// ── Geo Event ───────────────────────────────────────────────
export interface GeoEvent {
  id: string;
  lat: number;
  lng: number;
  label: string;
  severity: SeverityLower;
  detail: string;
  date: string;
  category: GeoCategory;
  actors: string[];
  cves: string[];
  source: string;
  dateAdded: string;
}

// ── Graph types ─────────────────────────────────────────────
export interface GraphNode {
  id: string;
  label: string;
  type: 'actor' | 'cve' | 'attack' | 'target' | 'campaign';
  severity?: Severity | SeverityLower;
  cvss?: number;
  color?: string;
  metadata?: Record<string, unknown>;
}

export interface GraphLink {
  id: number;
  sourceId: string;
  targetId: string;
  label: string;
  type: LinkType;
  confidence: number;
  dateAdded: string;
  source: string;
}

export interface GraphData {
  nodes: GraphNode[];
  links: GraphLink[];
}

// ── Campaign ────────────────────────────────────────────────
export interface Campaign {
  id: string;
  name: string;
  actors: string[];
  targets: string[];
  cves: string[];
  techniques: string[];
  description: string;
  startDate: string;
  severity: Severity;
  active: boolean;
  source: string;
  dateAdded: string;
}

// ── Timeline Event ──────────────────────────────────────────
export interface TimelineEvent {
  id: number;
  date: string;
  title: string;
  description: string;
  severity: Severity;
  category: EventCategory;
  relatedCVEs: string[];
  relatedActors: string[];
  source: string;
  dateAdded: string;
}

// ── Update Log ──────────────────────────────────────────────
export interface UpdateLog {
  id: number;
  timestamp: string;
  success: boolean;
  source: string;
  summary: string;
  newCVEs: number;
  newEvents: number;
  newActors: number;
  durationMs: number;
  rawResponse: string | null;
  error: string | null;
}

// ── Dashboard Stats ─────────────────────────────────────────
export interface DashboardStats {
  totalCVEs: number;
  criticalCVEs: number;
  exploitedInWild: number;
  activeActors: number;
  activeCampaigns: number;
  geoEvents: number;
  graphNodes: number;
  graphLinks: number;
  lastUpdate: string | null;
  threatLevel: Severity;
}

// ── API Response types ──────────────────────────────────────
export interface ApiResponse<T> {
  data: T;
  total?: number;
  page?: number;
  pageSize?: number;
}

export interface UpdateResult {
  success: boolean;
  summary: string;
  newCVEs: number;
  newEvents: number;
  newActors: number;
  durationMs: number;
  errors: string[];
}

// ── Claude Intel Response ───────────────────────────────────
export interface ClaudeIntelResponse {
  summary: string;
  threatLevel: Severity;
  newCVEs: Omit<CVE, 'dateAdded' | 'source' | 'references'>[];
  newEvents: Omit<TimelineEvent, 'id' | 'dateAdded' | 'source'>[];
  actorUpdates: {
    id: string;
    label: string;
    origin: string;
    update: string;
    active: boolean;
    newTTPs: string[];
  }[];
  campaignUpdates: {
    id: string;
    name: string;
    update: string;
    actors: string[];
    targets: string[];
    techniques: string[];
    active: boolean;
  }[];
  newGeoEvents: Omit<GeoEvent, 'id' | 'dateAdded' | 'source'>[];
  graphLinks: {
    source: string;
    target: string;
    label: string;
    type: LinkType;
  }[];
}

// ── Health ──────────────────────────────────────────────────
export interface HealthStatus {
  status: 'ok' | 'degraded' | 'error';
  uptime: number;
  db: boolean;
  lastUpdate: string | null;
  counts: {
    cves: number;
    actors: number;
    events: number;
    campaigns: number;
    geoEvents: number;
  };
}
