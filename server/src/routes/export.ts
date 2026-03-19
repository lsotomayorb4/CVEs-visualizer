import { Hono } from 'hono';
import { getDb } from '../db/client.js';
import { cves, threatActors, campaigns, graphLinks } from '../db/schema.js';

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: '#ef4444',
  HIGH: '#f97316',
  MEDIUM: '#eab308',
  LOW: '#22c55e',
};

const NODE_COLORS: Record<string, string> = {
  actor: '#ef4444',
  cve: '#f97316',
  attack: '#eab308',
  target: '#3b82f6',
  campaign: '#a855f7',
};

interface ExportNode {
  id: string;
  label: string;
  type: 'actor' | 'cve' | 'attack' | 'target' | 'campaign';
  severity?: string;
  cvss?: number;
  color: string;
}

interface ExportLink {
  id: number;
  sourceId: string;
  targetId: string;
  label: string;
  type: string;
  confidence: number;
  dateAdded: string;
  source: string;
}

const app = new Hono();

/**
 * Build the full graph data used by multiple export endpoints.
 */
function buildGraphData(): { nodes: ExportNode[]; links: ExportLink[] } {
  const db = getDb();
  const allActors = db.select().from(threatActors).all();
  const allCves = db.select().from(cves).all();
  const allCampaigns = db.select().from(campaigns).all();
  const allLinks = db.select().from(graphLinks).all();

  const nodeMap = new Map<string, ExportNode>();

  for (const actor of allActors) {
    nodeMap.set(actor.id, {
      id: actor.id,
      label: actor.label,
      type: 'actor',
      color: actor.color || NODE_COLORS.actor,
    });
  }

  for (const cve of allCves) {
    nodeMap.set(cve.id, {
      id: cve.id,
      label: cve.id,
      type: 'cve',
      severity: cve.severity,
      cvss: cve.cvss,
      color: SEVERITY_COLORS[cve.severity] || NODE_COLORS.cve,
    });
  }

  for (const campaign of allCampaigns) {
    nodeMap.set(campaign.id, {
      id: campaign.id,
      label: campaign.name,
      type: 'campaign',
      severity: campaign.severity,
      color: NODE_COLORS.campaign,
    });
  }

  for (const link of allLinks) {
    if (!nodeMap.has(link.sourceId)) {
      const virtualType = inferVirtualNodeType(link.type, 'source');
      nodeMap.set(link.sourceId, {
        id: link.sourceId,
        label: link.sourceId,
        type: virtualType,
        color: NODE_COLORS[virtualType],
      });
    }
    if (!nodeMap.has(link.targetId)) {
      const virtualType = inferVirtualNodeType(link.type, 'target');
      nodeMap.set(link.targetId, {
        id: link.targetId,
        label: link.targetId,
        type: virtualType,
        color: NODE_COLORS[virtualType],
      });
    }
  }

  const nodes = Array.from(nodeMap.values());
  const links: ExportLink[] = allLinks.map((l: any) => ({
    id: l.id,
    sourceId: l.sourceId,
    targetId: l.targetId,
    label: l.label,
    type: l.type,
    confidence: l.confidence,
    dateAdded: l.dateAdded,
    source: l.source,
  }));

  return { nodes, links };
}

function inferVirtualNodeType(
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

// ── Helpers ──────────────────────────────────────────────────

function escapeXml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function escapeCsv(value: unknown): string {
  const str = String(value ?? '');
  if (str.includes(',') || str.includes('"') || str.includes('\n') || str.includes('\r')) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

// ── GET /json - Export full graph as JSON ────────────────────

app.get('/json', (c) => {
  try {
    const graph = buildGraphData();

    c.header('Content-Type', 'application/json');
    c.header('Content-Disposition', 'attachment; filename="threat-graph.json"');

    return c.json({ data: graph });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return c.json({ error: 'Failed to export JSON', detail: message }, 500);
  }
});

// ── GET /csv/cves - Export CVEs as CSV ──────────────────────

app.get('/csv/cves', (c) => {
  const db = getDb();
  try {
    const allCves = db.select().from(cves).all();

    const headers = [
      'id',
      'cvss',
      'severity',
      'product',
      'vendor',
      'description',
      'exploitedInWild',
      'patchAvailable',
      'datePublished',
      'dateAdded',
      'attackVector',
      'cweId',
      'references',
      'source',
    ];

    const rows: string[] = [headers.join(',')];

    for (const cve of allCves) {
      const row = [
        escapeCsv(cve.id),
        escapeCsv(cve.cvss),
        escapeCsv(cve.severity),
        escapeCsv(cve.product),
        escapeCsv(cve.vendor),
        escapeCsv(cve.description),
        escapeCsv(cve.exploitedInWild),
        escapeCsv(cve.patchAvailable),
        escapeCsv(cve.datePublished),
        escapeCsv(cve.dateAdded),
        escapeCsv(cve.attackVector),
        escapeCsv(cve.cweId),
        escapeCsv(JSON.stringify(cve.references)),
        escapeCsv(cve.source),
      ];
      rows.push(row.join(','));
    }

    const csv = rows.join('\n');

    c.header('Content-Type', 'text/csv');
    c.header('Content-Disposition', 'attachment; filename="cves.csv"');

    return c.body(csv);
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return c.json({ error: 'Failed to export CVEs CSV', detail: message }, 500);
  }
});

// ── GET /csv/actors - Export actors as CSV ──────────────────

app.get('/csv/actors', (c) => {
  const db = getDb();
  try {
    const allActors = db.select().from(threatActors).all();

    const headers = [
      'id',
      'label',
      'origin',
      'lat',
      'lng',
      'color',
      'ttps',
      'description',
      'active',
      'lastSeen',
      'source',
      'dateAdded',
    ];

    const rows: string[] = [headers.join(',')];

    for (const actor of allActors) {
      const row = [
        escapeCsv(actor.id),
        escapeCsv(actor.label),
        escapeCsv(actor.origin),
        escapeCsv(actor.lat),
        escapeCsv(actor.lng),
        escapeCsv(actor.color),
        escapeCsv(JSON.stringify(actor.ttps)),
        escapeCsv(actor.description),
        escapeCsv(actor.active),
        escapeCsv(actor.lastSeen),
        escapeCsv(actor.source),
        escapeCsv(actor.dateAdded),
      ];
      rows.push(row.join(','));
    }

    const csv = rows.join('\n');

    c.header('Content-Type', 'text/csv');
    c.header('Content-Disposition', 'attachment; filename="threat-actors.csv"');

    return c.body(csv);
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return c.json({ error: 'Failed to export actors CSV', detail: message }, 500);
  }
});

// ── GET /gexf - Export graph as GEXF (XML for Gephi) ────────

app.get('/gexf', (c) => {
  try {
    const graph = buildGraphData();

    const lines: string[] = [];
    lines.push('<?xml version="1.0" encoding="UTF-8"?>');
    lines.push('<gexf xmlns="http://gexf.net/1.3" version="1.3">');
    lines.push('  <meta lastmodifieddate="' + new Date().toISOString().split('T')[0] + '">');
    lines.push('    <creator>CVES-Visualizer</creator>');
    lines.push('    <description>Cyber Threat Intelligence Graph</description>');
    lines.push('  </meta>');
    lines.push('  <graph defaultedgetype="directed">');

    // Node attributes
    lines.push('    <attributes class="node">');
    lines.push('      <attribute id="0" title="type" type="string"/>');
    lines.push('      <attribute id="1" title="severity" type="string"/>');
    lines.push('      <attribute id="2" title="cvss" type="float"/>');
    lines.push('      <attribute id="3" title="color" type="string"/>');
    lines.push('    </attributes>');

    // Edge attributes
    lines.push('    <attributes class="edge">');
    lines.push('      <attribute id="0" title="type" type="string"/>');
    lines.push('      <attribute id="1" title="confidence" type="float"/>');
    lines.push('      <attribute id="2" title="dateAdded" type="string"/>');
    lines.push('      <attribute id="3" title="source" type="string"/>');
    lines.push('    </attributes>');

    // Nodes
    lines.push('    <nodes>');
    for (const node of graph.nodes) {
      lines.push(`      <node id="${escapeXml(node.id)}" label="${escapeXml(node.label)}">`);
      lines.push('        <attvalues>');
      lines.push(`          <attvalue for="0" value="${escapeXml(node.type)}"/>`);
      if (node.severity) {
        lines.push(`          <attvalue for="1" value="${escapeXml(node.severity)}"/>`);
      }
      if (node.cvss !== undefined) {
        lines.push(`          <attvalue for="2" value="${node.cvss}"/>`);
      }
      lines.push(`          <attvalue for="3" value="${escapeXml(node.color)}"/>`);
      lines.push('        </attvalues>');

      // Viz color
      const hex = node.color.replace('#', '');
      const r = parseInt(hex.substring(0, 2), 16);
      const g = parseInt(hex.substring(2, 4), 16);
      const b = parseInt(hex.substring(4, 6), 16);
      lines.push(`        <viz:color r="${r}" g="${g}" b="${b}" xmlns:viz="http://gexf.net/1.3/viz"/>`);

      lines.push('      </node>');
    }
    lines.push('    </nodes>');

    // Edges
    lines.push('    <edges>');
    for (const link of graph.links) {
      lines.push(
        `      <edge id="${link.id}" source="${escapeXml(link.sourceId)}" target="${escapeXml(link.targetId)}" label="${escapeXml(link.label)}" weight="${link.confidence}">`,
      );
      lines.push('        <attvalues>');
      lines.push(`          <attvalue for="0" value="${escapeXml(link.type)}"/>`);
      lines.push(`          <attvalue for="1" value="${link.confidence}"/>`);
      lines.push(`          <attvalue for="2" value="${escapeXml(link.dateAdded)}"/>`);
      lines.push(`          <attvalue for="3" value="${escapeXml(link.source)}"/>`);
      lines.push('        </attvalues>');
      lines.push('      </edge>');
    }
    lines.push('    </edges>');

    lines.push('  </graph>');
    lines.push('</gexf>');

    const xml = lines.join('\n');

    c.header('Content-Type', 'application/xml');
    c.header('Content-Disposition', 'attachment; filename="threat-graph.gexf"');

    return c.body(xml);
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return c.json({ error: 'Failed to export GEXF', detail: message }, 500);
  }
});

// ── GET /graphml - Export graph as GraphML ──────────────────

app.get('/graphml', (c) => {
  try {
    const graph = buildGraphData();

    const lines: string[] = [];
    lines.push('<?xml version="1.0" encoding="UTF-8"?>');
    lines.push(
      '<graphml xmlns="http://graphml.graphstruct.org/xmlns" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://graphml.graphstruct.org/xmlns http://graphml.graphstruct.org/xmlns/1.0/graphml.xsd">',
    );

    // Key definitions for node attributes
    lines.push('  <key id="d0" for="node" attr.name="label" attr.type="string"/>');
    lines.push('  <key id="d1" for="node" attr.name="type" attr.type="string"/>');
    lines.push('  <key id="d2" for="node" attr.name="severity" attr.type="string"/>');
    lines.push('  <key id="d3" for="node" attr.name="cvss" attr.type="double"/>');
    lines.push('  <key id="d4" for="node" attr.name="color" attr.type="string"/>');

    // Key definitions for edge attributes
    lines.push('  <key id="e0" for="edge" attr.name="label" attr.type="string"/>');
    lines.push('  <key id="e1" for="edge" attr.name="type" attr.type="string"/>');
    lines.push('  <key id="e2" for="edge" attr.name="confidence" attr.type="double"/>');
    lines.push('  <key id="e3" for="edge" attr.name="dateAdded" attr.type="string"/>');
    lines.push('  <key id="e4" for="edge" attr.name="source" attr.type="string"/>');

    lines.push('  <graph id="ThreatIntelGraph" edgedefault="directed">');

    // Nodes
    for (const node of graph.nodes) {
      lines.push(`    <node id="${escapeXml(node.id)}">`);
      lines.push(`      <data key="d0">${escapeXml(node.label)}</data>`);
      lines.push(`      <data key="d1">${escapeXml(node.type)}</data>`);
      if (node.severity) {
        lines.push(`      <data key="d2">${escapeXml(node.severity)}</data>`);
      }
      if (node.cvss !== undefined) {
        lines.push(`      <data key="d3">${node.cvss}</data>`);
      }
      lines.push(`      <data key="d4">${escapeXml(node.color)}</data>`);
      lines.push('    </node>');
    }

    // Edges
    for (const link of graph.links) {
      lines.push(
        `    <edge id="e${link.id}" source="${escapeXml(link.sourceId)}" target="${escapeXml(link.targetId)}">`,
      );
      lines.push(`      <data key="e0">${escapeXml(link.label)}</data>`);
      lines.push(`      <data key="e1">${escapeXml(link.type)}</data>`);
      lines.push(`      <data key="e2">${link.confidence}</data>`);
      lines.push(`      <data key="e3">${escapeXml(link.dateAdded)}</data>`);
      lines.push(`      <data key="e4">${escapeXml(link.source)}</data>`);
      lines.push('    </edge>');
    }

    lines.push('  </graph>');
    lines.push('</graphml>');

    const xml = lines.join('\n');

    c.header('Content-Type', 'application/xml');
    c.header('Content-Disposition', 'attachment; filename="threat-graph.graphml"');

    return c.body(xml);
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return c.json({ error: 'Failed to export GraphML', detail: message }, 500);
  }
});

// ── GET /graph-hunter - Export in Graph Hunter compatible format ──

app.get('/graph-hunter', (c) => {
  try {
    const graph = buildGraphData();

    // Graph Hunter format: graph with temporal edges
    // Each node has id, label, type, properties
    // Each edge has source, target, label, type, timestamp for temporal analysis

    const hunterNodes = graph.nodes.map((node) => ({
      id: node.id,
      label: node.label,
      type: node.type,
      properties: {
        severity: node.severity || null,
        cvss: node.cvss || null,
        color: node.color,
      },
    }));

    const hunterEdges = graph.links.map((link) => ({
      id: `edge-${link.id}`,
      source: link.sourceId,
      target: link.targetId,
      label: link.label,
      type: link.type,
      weight: link.confidence,
      timestamp: link.dateAdded,
      properties: {
        confidence: link.confidence,
        dataSource: link.source,
      },
    }));

    const hunterGraph = {
      format: 'graph-hunter',
      version: '1.0',
      metadata: {
        name: 'Cyber Threat Intelligence Graph',
        description: 'Exported from CVES-Visualizer',
        exportDate: new Date().toISOString(),
        nodeCount: hunterNodes.length,
        edgeCount: hunterEdges.length,
        temporal: true,
      },
      graph: {
        directed: true,
        nodes: hunterNodes,
        edges: hunterEdges,
      },
    };

    c.header('Content-Type', 'application/json');
    c.header('Content-Disposition', 'attachment; filename="threat-graph-hunter.json"');

    return c.json(hunterGraph);
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return c.json({ error: 'Failed to export Graph Hunter format', detail: message }, 500);
  }
});

export default app;
