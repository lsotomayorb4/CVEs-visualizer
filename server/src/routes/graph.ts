import { Hono } from 'hono';
import { getDb } from '../db/client.js';
import { cves, threatActors, campaigns, graphLinks } from '../db/schema.js';

interface GraphNode {
  id: string;
  label: string;
  type: 'actor' | 'cve' | 'attack' | 'target' | 'campaign';
  severity?: string;
  cvss?: number;
  color?: string;
  metadata?: Record<string, unknown>;
}

interface GraphLinkRow {
  id: number;
  sourceId: string;
  targetId: string;
  label: string;
  type: string;
  confidence: number;
  dateAdded: string;
  source: string;
}

const NODE_COLORS: Record<string, string> = {
  actor: '#ef4444',
  cve: '#f97316',
  attack: '#eab308',
  target: '#3b82f6',
  campaign: '#a855f7',
};

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: '#ef4444',
  HIGH: '#f97316',
  MEDIUM: '#eab308',
  LOW: '#22c55e',
};

const app = new Hono();

// GET / - Return full graph data with nodes and links
app.get('/', (c) => {
  const db = getDb();
  try {
    // Fetch all actors, CVEs, campaigns, and links
    const allActors = db.select().from(threatActors).all();
    const allCves = db.select().from(cves).all();
    const allCampaigns = db.select().from(campaigns).all();
    const allLinks = db.select().from(graphLinks).all();

    const nodeMap = new Map<string, GraphNode>();

    // Build actor nodes
    for (const actor of allActors) {
      nodeMap.set(actor.id, {
        id: actor.id,
        label: actor.label,
        type: 'actor',
        color: actor.color || NODE_COLORS.actor,
        metadata: {
          origin: actor.origin,
          active: actor.active,
          description: actor.description,
          ttps: actor.ttps,
          lastSeen: actor.lastSeen,
        },
      });
    }

    // Build CVE nodes
    for (const cve of allCves) {
      nodeMap.set(cve.id, {
        id: cve.id,
        label: `${cve.id} (${cve.cvss})`,
        type: 'cve',
        severity: cve.severity,
        cvss: cve.cvss,
        color: SEVERITY_COLORS[cve.severity] || NODE_COLORS.cve,
        metadata: {
          product: cve.product,
          vendor: cve.vendor,
          description: cve.description,
          exploitedInWild: cve.exploitedInWild,
          patchAvailable: cve.patchAvailable,
          attackVector: cve.attackVector,
          datePublished: cve.datePublished,
        },
      });
    }

    // Build campaign nodes
    for (const campaign of allCampaigns) {
      nodeMap.set(campaign.id, {
        id: campaign.id,
        label: campaign.name,
        type: 'campaign',
        severity: campaign.severity,
        color: NODE_COLORS.campaign,
        metadata: {
          description: campaign.description,
          active: campaign.active,
          actors: campaign.actors,
          targets: campaign.targets,
          techniques: campaign.techniques,
          startDate: campaign.startDate,
        },
      });
    }

    // Process links - create virtual nodes for any source/target IDs not in existing nodes
    for (const link of allLinks) {
      if (!nodeMap.has(link.sourceId)) {
        const virtualType = inferNodeType(link.type, 'source');
        nodeMap.set(link.sourceId, {
          id: link.sourceId,
          label: formatNodeLabel(link.sourceId),
          type: virtualType,
          color: NODE_COLORS[virtualType],
        });
      }

      if (!nodeMap.has(link.targetId)) {
        const virtualType = inferNodeType(link.type, 'target');
        nodeMap.set(link.targetId, {
          id: link.targetId,
          label: formatNodeLabel(link.targetId),
          type: virtualType,
          color: NODE_COLORS[virtualType],
        });
      }
    }

    const nodes = Array.from(nodeMap.values());

    const links: GraphLinkRow[] = allLinks.map((link: any) => ({
      id: link.id,
      sourceId: link.sourceId,
      targetId: link.targetId,
      label: link.label,
      type: link.type,
      confidence: link.confidence,
      dateAdded: link.dateAdded,
      source: link.source,
    }));

    return c.json({ nodes, links });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return c.json({ error: 'Failed to build graph data', detail: message }, 500);
  }
});

/**
 * Infer the type of a virtual node based on the link type and whether it is a source or target.
 * - 'targets' link: the target side is a 'target' node, source side is 'attack'
 * - 'exploits' link: the target side is a 'cve' node, source side is 'attack'
 * - 'uses' link: the target side is an 'attack' node, source side is 'actor'
 * - 'includes' link: could be campaign-related
 * - 'affects' link: the target side is a 'target' node
 * Default to 'attack' for sources and 'target' for targets.
 */
function inferNodeType(
  linkType: string,
  side: 'source' | 'target',
): 'actor' | 'cve' | 'attack' | 'target' | 'campaign' {
  if (side === 'target') {
    switch (linkType) {
      case 'targets':
      case 'affects':
        return 'target';
      case 'exploits':
        return 'cve';
      case 'uses':
        return 'attack';
      case 'includes':
        return 'target';
      default:
        return 'target';
    }
  } else {
    // source side
    switch (linkType) {
      case 'targets':
      case 'exploits':
      case 'uses':
        return 'attack';
      case 'includes':
        return 'campaign';
      case 'affects':
        return 'attack';
      default:
        return 'attack';
    }
  }
}

function formatNodeLabel(id: string): string {
  return id
    .replace(/^(attack-|target-)/, '')
    .split('-')
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(' ');
}

export default app;
