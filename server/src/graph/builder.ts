import { getDb } from '../db/client.js';
import { cves, threatActors, campaigns, graphLinks } from '../db/schema.js';
import type { GraphNode, GraphLink, GraphData } from 'shared';
import { SEVERITY_COLORS, NODE_COLORS } from 'shared';

export function buildGraph(): GraphData {
  const db = getDb();
  const nodes: Map<string, GraphNode> = new Map();
  const links: GraphLink[] = [];

  // Build actor nodes
  const actors = db.select().from(threatActors).all();
  for (const actor of actors) {
    nodes.set(actor.id, {
      id: actor.id,
      label: actor.label,
      type: 'actor',
      color: actor.color,
      metadata: { origin: actor.origin, active: actor.active, ttps: actor.ttps },
    });
  }

  // Build CVE nodes
  const allCves = db.select().from(cves).all();
  for (const cve of allCves) {
    nodes.set(cve.id, {
      id: cve.id,
      label: `${cve.id} (${cve.cvss})`,
      type: 'cve',
      severity: cve.severity as any,
      cvss: cve.cvss,
      color: SEVERITY_COLORS[cve.severity as keyof typeof SEVERITY_COLORS] || '#f97316',
      metadata: { product: cve.product, vendor: cve.vendor, exploitedInWild: cve.exploitedInWild },
    });
  }

  // Build campaign nodes
  const allCampaigns = db.select().from(campaigns).all();
  for (const camp of allCampaigns) {
    nodes.set(camp.id, {
      id: camp.id,
      label: camp.name,
      type: 'campaign',
      severity: camp.severity as any,
      color: NODE_COLORS.campaign,
      metadata: { active: camp.active, actors: camp.actors, targets: camp.targets },
    });
  }

  // Build links and virtual nodes
  const allLinks = db.select().from(graphLinks).all();
  for (const link of allLinks) {
    // Create virtual nodes for source/target if not already in the map
    if (!nodes.has(link.sourceId)) {
      const nodeType = inferNodeType(link.sourceId);
      nodes.set(link.sourceId, {
        id: link.sourceId,
        label: formatLabel(link.sourceId),
        type: nodeType,
        color: NODE_COLORS[nodeType] || '#6b7280',
      });
    }
    if (!nodes.has(link.targetId)) {
      const nodeType = inferNodeType(link.targetId);
      nodes.set(link.targetId, {
        id: link.targetId,
        label: formatLabel(link.targetId),
        type: nodeType,
        color: NODE_COLORS[nodeType] || '#6b7280',
      });
    }

    links.push({
      id: link.id,
      sourceId: link.sourceId,
      targetId: link.targetId,
      label: link.label,
      type: link.type as any,
      confidence: link.confidence,
      dateAdded: link.dateAdded,
      source: link.source,
    });
  }

  return { nodes: Array.from(nodes.values()), links };
}

function inferNodeType(id: string): GraphNode['type'] {
  if (id.startsWith('attack-')) return 'attack';
  if (id.startsWith('target-')) return 'target';
  if (id.startsWith('CVE-')) return 'cve';
  return 'target';
}

function formatLabel(id: string): string {
  return id
    .replace(/^(attack-|target-)/, '')
    .split('-')
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(' ');
}
