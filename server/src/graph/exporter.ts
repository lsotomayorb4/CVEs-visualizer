import type { GraphData } from 'shared';

export function toGEXF(graph: GraphData): string {
  const escXml = (s: string) =>
    s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

  let xml = `<?xml version="1.0" encoding="UTF-8"?>
<gexf xmlns="http://gexf.net/1.3" xmlns:viz="http://gexf.net/1.3/viz" version="1.3">
  <meta lastmodifieddate="${new Date().toISOString().split('T')[0]}">
    <creator>CTI Dashboard — BASE4 Security</creator>
    <description>Cyber Threat Intelligence Graph</description>
  </meta>
  <graph defaultedgetype="directed" mode="static">
    <attributes class="node" mode="static">
      <attribute id="0" title="type" type="string"/>
      <attribute id="1" title="severity" type="string"/>
      <attribute id="2" title="cvss" type="float"/>
    </attributes>
    <attributes class="edge" mode="static">
      <attribute id="0" title="type" type="string"/>
      <attribute id="1" title="confidence" type="float"/>
    </attributes>
    <nodes>
`;

  for (const node of graph.nodes) {
    xml += `      <node id="${escXml(node.id)}" label="${escXml(node.label)}">
        <attvalues>
          <attvalue for="0" value="${escXml(node.type)}"/>
          ${node.severity ? `<attvalue for="1" value="${escXml(String(node.severity))}"/>` : ''}
          ${node.cvss ? `<attvalue for="2" value="${node.cvss}"/>` : ''}
        </attvalues>
        ${node.color ? `<viz:color hex="${escXml(node.color)}"/>` : ''}
      </node>
`;
  }

  xml += `    </nodes>
    <edges>
`;

  for (const link of graph.links) {
    xml += `      <edge id="${link.id}" source="${escXml(link.sourceId)}" target="${escXml(link.targetId)}" label="${escXml(link.label)}">
        <attvalues>
          <attvalue for="0" value="${escXml(link.type)}"/>
          <attvalue for="1" value="${link.confidence}"/>
        </attvalues>
      </edge>
`;
  }

  xml += `    </edges>
  </graph>
</gexf>`;

  return xml;
}

export function toGraphML(graph: GraphData): string {
  const escXml = (s: string) =>
    s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

  let xml = `<?xml version="1.0" encoding="UTF-8"?>
<graphml xmlns="http://graphml.graphstruct.org/graphml">
  <key id="d0" for="node" attr.name="label" attr.type="string"/>
  <key id="d1" for="node" attr.name="type" attr.type="string"/>
  <key id="d2" for="node" attr.name="severity" attr.type="string"/>
  <key id="d3" for="node" attr.name="cvss" attr.type="double"/>
  <key id="d4" for="edge" attr.name="label" attr.type="string"/>
  <key id="d5" for="edge" attr.name="type" attr.type="string"/>
  <key id="d6" for="edge" attr.name="confidence" attr.type="double"/>
  <graph id="G" edgedefault="directed">
`;

  for (const node of graph.nodes) {
    xml += `    <node id="${escXml(node.id)}">
      <data key="d0">${escXml(node.label)}</data>
      <data key="d1">${escXml(node.type)}</data>
      ${node.severity ? `<data key="d2">${escXml(String(node.severity))}</data>` : ''}
      ${node.cvss ? `<data key="d3">${node.cvss}</data>` : ''}
    </node>
`;
  }

  for (const link of graph.links) {
    xml += `    <edge id="e${link.id}" source="${escXml(link.sourceId)}" target="${escXml(link.targetId)}">
      <data key="d4">${escXml(link.label)}</data>
      <data key="d5">${escXml(link.type)}</data>
      <data key="d6">${link.confidence}</data>
    </edge>
`;
  }

  xml += `  </graph>
</graphml>`;

  return xml;
}

export function toGraphHunter(graph: GraphData): object {
  return {
    format: 'graph-hunter-v1',
    metadata: {
      source: 'CTI Dashboard — BASE4 Security',
      exportedAt: new Date().toISOString(),
      nodeCount: graph.nodes.length,
      edgeCount: graph.links.length,
    },
    nodes: graph.nodes.map((n) => ({
      id: n.id,
      label: n.label,
      type: n.type,
      properties: {
        severity: n.severity,
        cvss: n.cvss,
        color: n.color,
        ...n.metadata,
      },
    })),
    edges: graph.links.map((l) => ({
      id: `e${l.id}`,
      source: l.sourceId,
      target: l.targetId,
      label: l.label,
      type: l.type,
      properties: {
        confidence: l.confidence,
        timestamp: l.dateAdded,
        source: l.source,
      },
    })),
  };
}
