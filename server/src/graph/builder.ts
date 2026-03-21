import { getDb } from '../db/client.js';
import { cves, threatActors, campaigns, graphLinks, geoEvents } from '../db/schema.js';
import type { GraphNode, GraphLink, GraphData } from 'shared';
import { SEVERITY_COLORS, NODE_COLORS } from 'shared';

// Stopwords that shouldn't be vendor names
const VENDOR_STOPWORDS = new Set([
  'a', 'an', 'the', 'in', 'on', 'for', 'of', 'to', 'by', 'at', 'is', 'it',
  'unknown', 'n/a', 'vulnerability', 'improper', 'rejected', 'missing',
  'flaw', 'issue', 'bug', 'file', 'open', 'cross-site', 'sql', 'buffer',
  'use-after-free', 'out-of-bounds', 'stack-based', 'heap-based', 'null',
  'integer', 'memory', 'remote', 'local', 'this', 'that', 'there',
]);

function isValidVendor(vendor: string): boolean {
  if (!vendor || vendor.length < 2) return false;
  return !VENDOR_STOPWORDS.has(vendor.toLowerCase());
}

function vendorId(vendor: string): string {
  return `vendor-${vendor.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')}`;
}

/**
 * Build a connected threat intelligence graph.
 * Only includes nodes that participate in at least one relationship.
 */
export function buildGraph(): GraphData {
  const db = getDb();
  const nodes: Map<string, GraphNode> = new Map();
  const linkList: GraphLink[] = [];
  let linkId = 1000;

  // ── 1. Load all data ──────────────────────────────────────────

  const allActors = db.select().from(threatActors).all();
  const allCves = db.select().from(cves).all();
  const allCampaigns = db.select().from(campaigns).all();
  const allDbLinks = db.select().from(graphLinks).all();
  const allGeoEvents = db.select().from(geoEvents).all();

  // ── 2. Build actor nodes ──────────────────────────────────────

  for (const actor of allActors) {
    nodes.set(actor.id, {
      id: actor.id,
      label: actor.label,
      type: 'actor',
      color: actor.color,
      metadata: {
        origin: actor.origin,
        active: actor.active,
        description: actor.description,
        ttps: actor.ttps,
        lastSeen: actor.lastSeen,
      },
    });
  }

  // ── 3. Build campaign nodes ───────────────────────────────────

  for (const camp of allCampaigns) {
    nodes.set(camp.id, {
      id: camp.id,
      label: camp.name,
      type: 'campaign',
      severity: camp.severity as any,
      color: NODE_COLORS.campaign,
      metadata: {
        active: camp.active,
        actors: camp.actors,
        targets: camp.targets,
        description: camp.description,
      },
    });

    // Link campaign → actors
    const campActors = (camp.actors ?? []) as string[];
    for (const actorRef of campActors) {
      const matched = findMatchingNodeId(nodes, actorRef, 'actor');
      if (matched) {
        linkList.push(makeLink(linkId++, camp.id, matched, 'attributed to', 'includes', camp.dateAdded));
      }
    }

    // Link campaign → CVEs
    const campCves = (camp.cves ?? []) as string[];
    for (const cveId of campCves) {
      // Will be resolved later after CVE nodes are created
      linkList.push(makeLink(linkId++, camp.id, cveId, 'exploits', 'exploits', camp.dateAdded));
    }
  }

  // ── 4. Link actors to CVEs via geo events ─────────────────────

  for (const geo of allGeoEvents) {
    const geoActors = (geo.actors ?? []) as string[];
    const geoCves = (geo.cves ?? []) as string[];

    for (const actorRef of geoActors) {
      const matched = findMatchingNodeId(nodes, actorRef, 'actor');
      if (!matched) continue;
      for (const cveId of geoCves) {
        linkList.push(makeLink(linkId++, matched, cveId, 'exploits', 'exploits', geo.dateAdded));
      }
    }
  }

  // ── 5. Add explicit DB links ──────────────────────────────────

  for (const link of allDbLinks) {
    linkList.push({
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

  // ── 6. Identify which CVEs are referenced by links ────────────

  const referencedCveIds = new Set<string>();
  for (const link of linkList) {
    if (link.sourceId.startsWith('CVE-')) referencedCveIds.add(link.sourceId);
    if (link.targetId.startsWith('CVE-')) referencedCveIds.add(link.targetId);
  }

  // ── 7. Group CVEs by vendor → create vendor clusters ──────────

  const vendorCves = new Map<string, typeof allCves>();
  for (const cve of allCves) {
    const vendor = (cve.vendor || '').trim();
    if (!isValidVendor(vendor)) continue;
    const vid = vendorId(vendor);
    if (!vendorCves.has(vid)) vendorCves.set(vid, []);
    vendorCves.get(vid)!.push(cve);
  }

  // Create vendor nodes for vendors with 3+ CVEs (meaningful clusters)
  for (const [vid, vCves] of vendorCves) {
    if (vCves.length < 3) continue;

    const vendorName = vCves[0].vendor!;
    nodes.set(vid, {
      id: vid,
      label: vendorName,
      type: 'target',
      color: NODE_COLORS.target || '#3b82f6',
      metadata: { cveCount: vCves.length },
    });

    // Add top CVEs for this vendor (critical/high only, max 5 per vendor)
    const topCves = vCves
      .filter(c => c.severity === 'CRITICAL' || c.severity === 'HIGH' || c.exploitedInWild)
      .sort((a, b) => b.cvss - a.cvss)
      .slice(0, 5);

    for (const cve of topCves) {
      referencedCveIds.add(cve.id);
      linkList.push(makeLink(linkId++, cve.id, vid, 'affects', 'affects', cve.dateAdded));
    }
  }

  // ── 8. Create CVE nodes for all referenced CVEs ───────────────

  const cveMap = new Map(allCves.map(c => [c.id, c]));
  for (const cveId of referencedCveIds) {
    if (nodes.has(cveId)) continue;
    const cve = cveMap.get(cveId);
    if (!cve) continue;

    nodes.set(cve.id, {
      id: cve.id,
      label: `${cve.id} (${cve.cvss})`,
      type: 'cve',
      severity: cve.severity as any,
      cvss: cve.cvss,
      color: SEVERITY_COLORS[cve.severity as keyof typeof SEVERITY_COLORS] || '#f97316',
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

  // Also add top CRITICAL CVEs that are exploited in wild (always interesting)
  for (const cve of allCves) {
    if (nodes.has(cve.id)) continue;
    if (cve.severity === 'CRITICAL' && cve.exploitedInWild) {
      nodes.set(cve.id, {
        id: cve.id,
        label: `${cve.id} (${cve.cvss})`,
        type: 'cve',
        severity: cve.severity as any,
        cvss: cve.cvss,
        color: SEVERITY_COLORS.CRITICAL,
        metadata: {
          product: cve.product,
          vendor: cve.vendor,
          description: cve.description,
          exploitedInWild: true,
          patchAvailable: cve.patchAvailable,
          attackVector: cve.attackVector,
          datePublished: cve.datePublished,
        },
      });
    }
  }

  // ── 9. Create shared TTP nodes between actors ─────────────────

  const ttpActors = new Map<string, string[]>();
  for (const actor of allActors) {
    const ttps = (actor.ttps ?? []) as string[];
    for (const ttp of ttps) {
      if (!ttpActors.has(ttp)) ttpActors.set(ttp, []);
      ttpActors.get(ttp)!.push(actor.id);
    }
  }

  for (const [ttp, actorIds] of ttpActors) {
    if (actorIds.length < 2) continue;
    const ttpNodeId = `attack-${ttp}`;
    nodes.set(ttpNodeId, {
      id: ttpNodeId,
      label: ttp,
      type: 'attack',
      color: NODE_COLORS.attack || '#a855f7',
    });
    for (const actorId of actorIds) {
      linkList.push(makeLink(linkId++, actorId, ttpNodeId, 'uses', 'uses', new Date().toISOString()));
    }
  }

  // ── 10. Create virtual nodes for link endpoints not yet in map ─

  for (const link of linkList) {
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
  }

  // ── 11. Deduplicate links ─────────────────────────────────────

  const linkSet = new Set<string>();
  const dedupedLinks: GraphLink[] = [];
  for (const link of linkList) {
    const key = `${link.sourceId}→${link.targetId}→${link.type}`;
    if (!linkSet.has(key)) {
      linkSet.add(key);
      dedupedLinks.push(link);
    }
  }

  // ── 12. Final prune: remove nodes with zero connections ───────

  const connectedIds = new Set<string>();
  for (const link of dedupedLinks) {
    connectedIds.add(link.sourceId);
    connectedIds.add(link.targetId);
  }

  const finalNodes = Array.from(nodes.values()).filter(
    n => connectedIds.has(n.id) || n.type === 'actor' || n.type === 'campaign'
  );

  return { nodes: finalNodes, links: dedupedLinks };
}

// ── Helpers ──────────────────────────────────────────────────────

function makeLink(
  id: number, sourceId: string, targetId: string,
  label: string, type: string, dateAdded: string,
): GraphLink {
  return { id, sourceId, targetId, label, type: type as any, confidence: 0.8, dateAdded, source: 'auto' };
}

function findMatchingNodeId(
  nodes: Map<string, GraphNode>, searchId: string, expectedType: string,
): string | null {
  if (nodes.has(searchId) && nodes.get(searchId)!.type === expectedType) return searchId;
  const searchLower = searchId.toLowerCase().replace(/[^a-z0-9]/g, '');
  for (const [nodeId, node] of nodes) {
    if (node.type !== expectedType) continue;
    const nodeLower = nodeId.toLowerCase().replace(/[^a-z0-9]/g, '');
    const labelLower = node.label.toLowerCase().replace(/[^a-z0-9]/g, '');
    if (nodeLower.includes(searchLower) || labelLower.includes(searchLower) || searchLower.includes(nodeLower)) {
      return nodeId;
    }
  }
  return null;
}

function inferNodeType(id: string): GraphNode['type'] {
  if (id.startsWith('attack-') || id.startsWith('T1')) return 'attack';
  if (id.startsWith('target-') || id.startsWith('vendor-')) return 'target';
  if (id.startsWith('CVE-')) return 'cve';
  return 'target';
}

function formatLabel(id: string): string {
  return id
    .replace(/^(attack-|target-|vendor-)/, '')
    .split('-')
    .map(w => w.charAt(0).toUpperCase() + w.slice(1))
    .join(' ');
}
