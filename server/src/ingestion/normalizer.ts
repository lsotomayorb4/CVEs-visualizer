import { v4 as uuidv4 } from 'uuid';
import { logger } from '../utils/logger.js';
import type {
  CVE,
  GeoEvent,
  TimelineEvent,
  Campaign,
  ThreatActor,
  ClaudeIntelResponse,
  Severity,
  GraphLink,
} from 'shared';

// ── Input types ─────────────────────────────────────────────────

export interface NormalizerInput {
  nvdCves: CVE[];
  kevCveIds: Set<string>;
  claudeIntel?: ClaudeIntelResponse | null;
  aiIntel?: ClaudeIntelResponse | null;
}

export interface NormalizedData {
  cves: CVE[];
  geoEvents: GeoEvent[];
  timelineEvents: Omit<TimelineEvent, 'id'>[];
  campaigns: Campaign[];
  threatActors: Partial<ThreatActor>[];
  graphLinks: Omit<GraphLink, 'id'>[];
}

// ── Helpers ─────────────────────────────────────────────────────

function severityToLower(severity: Severity): 'critical' | 'high' | 'medium' | 'low' {
  return severity.toLowerCase() as 'critical' | 'high' | 'medium' | 'low';
}

const ACTOR_ORIGIN_COORDS: Record<string, { lat: number; lng: number }> = {
  'China': { lat: 39.9042, lng: 116.4074 },
  'Russia': { lat: 55.7558, lng: 37.6173 },
  'North Korea': { lat: 39.0392, lng: 125.7625 },
  'Iran': { lat: 35.6892, lng: 51.389 },
  'United States': { lat: 38.9072, lng: -77.0369 },
  'Israel': { lat: 31.7683, lng: 35.2137 },
  'India': { lat: 28.6139, lng: 77.209 },
  'Pakistan': { lat: 33.6844, lng: 73.0479 },
  'Turkey': { lat: 39.9334, lng: 32.8597 },
  'Brazil': { lat: -15.7975, lng: -47.8919 },
  'Ukraine': { lat: 50.4501, lng: 30.5234 },
  'Vietnam': { lat: 21.0278, lng: 105.8342 },
  'South Korea': { lat: 37.5665, lng: 126.978 },
  'Unknown': { lat: 0, lng: 0 },
};

function getCoordsForOrigin(origin: string): { lat: number; lng: number } {
  const normalized = origin.trim();
  if (ACTOR_ORIGIN_COORDS[normalized]) {
    return ACTOR_ORIGIN_COORDS[normalized];
  }
  // Partial match
  for (const [key, coords] of Object.entries(ACTOR_ORIGIN_COORDS)) {
    if (normalized.toLowerCase().includes(key.toLowerCase())) {
      return coords;
    }
  }
  return { lat: 0, lng: 0 };
}

// ── Main normalizer ─────────────────────────────────────────────

export function normalizeData(input: NormalizerInput): NormalizedData {
  const { nvdCves, kevCveIds } = input;
  const claudeIntel = input.aiIntel ?? input.claudeIntel ?? null;
  const now = new Date().toISOString();

  logger.info(
    {
      nvdCount: nvdCves.length,
      kevCount: kevCveIds.size,
      hasClaude: claudeIntel !== null,
    },
    'Starting data normalization',
  );

  // ── 1. Deduplicate and merge CVEs ─────────────────────────────
  const cveMap = new Map<string, CVE>();

  // NVD CVEs are primary
  for (const cve of nvdCves) {
    cveMap.set(cve.id, { ...cve });
  }

  // Enrich with CISA KEV exploited status
  for (const cveId of kevCveIds) {
    const existing = cveMap.get(cveId);
    if (existing) {
      existing.exploitedInWild = true;
    }
  }

  // Merge Claude CVEs (only add new ones not already from NVD)
  if (claudeIntel?.newCVEs) {
    for (const claudeCve of claudeIntel.newCVEs) {
      if (!cveMap.has(claudeCve.id)) {
        cveMap.set(claudeCve.id, {
          ...claudeCve,
          dateAdded: now,
          source: 'claude',
          references: [],
        });
      } else {
        // Enrich existing CVE with Claude context
        const existing = cveMap.get(claudeCve.id)!;
        if (claudeCve.exploitedInWild) {
          existing.exploitedInWild = true;
        }
        if (claudeCve.patchAvailable) {
          existing.patchAvailable = true;
        }
      }
    }
  }

  const mergedCves = Array.from(cveMap.values());

  // ── 2. Create GeoEvents from Claude data ──────────────────────
  const geoEvents: GeoEvent[] = [];

  if (claudeIntel?.newGeoEvents) {
    for (const event of claudeIntel.newGeoEvents) {
      geoEvents.push({
        id: uuidv4(),
        lat: event.lat,
        lng: event.lng,
        label: event.label,
        severity: event.severity,
        detail: event.detail,
        date: event.date,
        category: event.category,
        actors: event.actors ?? [],
        cves: event.cves ?? [],
        source: 'claude',
        dateAdded: now,
      });
    }
  }

  // ── 3. Create TimelineEvents from Claude data ─────────────────
  const timelineEvents: Omit<TimelineEvent, 'id'>[] = [];

  if (claudeIntel?.newEvents) {
    for (const event of claudeIntel.newEvents) {
      timelineEvents.push({
        date: event.date,
        title: event.title,
        description: event.description,
        severity: event.severity,
        category: event.category,
        relatedCVEs: event.relatedCVEs ?? [],
        relatedActors: event.relatedActors ?? [],
        source: 'claude',
        dateAdded: now,
      });
    }
  }

  // ── 4. Create Campaigns from Claude data ──────────────────────
  const campaigns: Campaign[] = [];

  if (claudeIntel?.campaignUpdates) {
    for (const update of claudeIntel.campaignUpdates) {
      campaigns.push({
        id: update.id,
        name: update.name,
        actors: update.actors ?? [],
        targets: update.targets ?? [],
        cves: [],
        techniques: update.techniques ?? [],
        description: update.update,
        startDate: now,
        severity: 'HIGH' as Severity,
        active: update.active,
        source: 'claude',
        dateAdded: now,
      });
    }
  }

  // ── 5. Create/update ThreatActors from Claude data ────────────
  const threatActors: Partial<ThreatActor>[] = [];

  if (claudeIntel?.actorUpdates) {
    for (const actor of claudeIntel.actorUpdates) {
      const coords = getCoordsForOrigin(actor.origin);
      threatActors.push({
        id: actor.id,
        label: actor.label,
        origin: actor.origin,
        lat: coords.lat,
        lng: coords.lng,
        color: '#ef4444',
        ttps: actor.newTTPs ?? [],
        description: actor.update,
        active: actor.active,
        lastSeen: now,
        source: 'claude',
        dateAdded: now,
      });
    }
  }

  // ── 6. Create GraphLinks from Claude data ─────────────────────
  const graphLinks: Omit<GraphLink, 'id'>[] = [];

  if (claudeIntel?.graphLinks) {
    for (const link of claudeIntel.graphLinks) {
      graphLinks.push({
        sourceId: link.source,
        targetId: link.target,
        label: link.label,
        type: link.type,
        confidence: 0.8,
        dateAdded: now,
        source: 'claude',
      });
    }
  }

  logger.info(
    {
      cves: mergedCves.length,
      geoEvents: geoEvents.length,
      timelineEvents: timelineEvents.length,
      campaigns: campaigns.length,
      threatActors: threatActors.length,
      graphLinks: graphLinks.length,
    },
    'Data normalization complete',
  );

  return {
    cves: mergedCves,
    geoEvents,
    timelineEvents,
    campaigns,
    threatActors,
    graphLinks,
  };
}
