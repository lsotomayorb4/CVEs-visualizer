import type { GraphData, GraphNode } from 'shared';

export interface GraphMetrics {
  totalNodes: number;
  totalLinks: number;
  avgDegree: number;
  maxDegree: { node: string; degree: number };
  components: number;
  degreeCentrality: Map<string, number>;
  topNodes: Array<{ id: string; label: string; degree: number; type: string }>;
}

export function analyzeGraph(graph: GraphData): GraphMetrics {
  const adjacency = new Map<string, Set<string>>();

  // Build adjacency list
  for (const node of graph.nodes) {
    adjacency.set(node.id, new Set());
  }
  for (const link of graph.links) {
    if (!adjacency.has(link.sourceId)) adjacency.set(link.sourceId, new Set());
    if (!adjacency.has(link.targetId)) adjacency.set(link.targetId, new Set());
    adjacency.get(link.sourceId)!.add(link.targetId);
    adjacency.get(link.targetId)!.add(link.sourceId);
  }

  // Degree centrality
  const degreeCentrality = new Map<string, number>();
  let maxDegree = { node: '', degree: 0 };
  let totalDegree = 0;

  for (const [nodeId, neighbors] of adjacency) {
    const degree = neighbors.size;
    degreeCentrality.set(nodeId, degree);
    totalDegree += degree;
    if (degree > maxDegree.degree) {
      maxDegree = { node: nodeId, degree };
    }
  }

  const avgDegree = adjacency.size > 0 ? totalDegree / adjacency.size : 0;

  // Connected components via BFS
  const visited = new Set<string>();
  let components = 0;

  for (const nodeId of adjacency.keys()) {
    if (!visited.has(nodeId)) {
      components++;
      const queue = [nodeId];
      while (queue.length > 0) {
        const current = queue.shift()!;
        if (visited.has(current)) continue;
        visited.add(current);
        for (const neighbor of adjacency.get(current) || []) {
          if (!visited.has(neighbor)) queue.push(neighbor);
        }
      }
    }
  }

  // Top nodes by degree
  const nodeMap = new Map(graph.nodes.map((n) => [n.id, n]));
  const topNodes = Array.from(degreeCentrality.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([id, degree]) => {
      const node = nodeMap.get(id);
      return {
        id,
        label: node?.label || id,
        degree,
        type: node?.type || 'unknown',
      };
    });

  return {
    totalNodes: graph.nodes.length,
    totalLinks: graph.links.length,
    avgDegree: Math.round(avgDegree * 100) / 100,
    maxDegree,
    components,
    degreeCentrality,
    topNodes,
  };
}
