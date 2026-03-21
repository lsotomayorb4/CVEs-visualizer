/**
 * Graph Analyzer — Algebraic Analysis of Threat Intelligence Graphs
 *
 * Implements concepts from BlastRadius (Sotomayor, BASE4 Security, 2026):
 * - Semiring-parameterized path analysis (Tropical semiring for shortest attack paths)
 * - Blast radius computation with exponential decay (Def. 4.1, 4.2)
 * - Risk scoring function (Def. 5.1)
 * - Betweenness centrality for transit-node identification (Sec. 8.1)
 * - Greedy defense optimization with submodular guarantees (Thm. 5.5, Alg. 2)
 * - CVSS-to-weight conversion analogous to EPSS weighting (Eq. 2-3)
 *
 * All analyses are deterministic and require no ML training.
 */

import type { GraphData, GraphNode, GraphLink } from 'shared';

// ── Weight Computation (BlastRadius §2.1) ─────────────────────────

/**
 * Convert CVSS score to edge weight.
 * Lower weight = easier exploitation (BlastRadius Eq. 3).
 * φ_CVSS(score) = 1.0 − score/10.0
 */
function cvssToWeight(cvss: number): number {
  return Math.max(0.05, 1.0 - cvss / 10.0);
}

/**
 * Assign traversal weight to a graph edge based on type and connected nodes.
 * Mirrors BlastRadius Table 1 base weights.
 */
function edgeWeight(link: GraphLink, nodeMap: Map<string, GraphNode>): number {
  const BASE_WEIGHTS: Record<string, number> = {
    exploits: 0.2,   // Direct exploitation — easy to traverse
    uses: 0.3,       // Technique usage
    targets: 0.4,    // Targeting relationship
    affects: 0.5,    // Product/vendor affected
    includes: 0.3,   // Campaign inclusion
  };

  let w = BASE_WEIGHTS[link.type] ?? 0.5;

  // If source is a CVE, factor in its CVSS
  const sourceNode = nodeMap.get(link.sourceId);
  if (sourceNode?.type === 'cve' && sourceNode.cvss) {
    w *= cvssToWeight(sourceNode.cvss);
  }

  // Confidence adjustment
  w *= (2.0 - (link.confidence ?? 0.8));

  return Math.max(0.01, w);
}

// ── Directed Adjacency ────────────────────────────────────────────

interface AdjEntry { target: string; weight: number; linkId: number; }

function buildDirectedAdj(
  graph: GraphData,
  nodeMap: Map<string, GraphNode>,
): Map<string, AdjEntry[]> {
  const adj = new Map<string, AdjEntry[]>();
  for (const node of graph.nodes) adj.set(node.id, []);
  for (const link of graph.links) {
    if (!adj.has(link.sourceId)) adj.set(link.sourceId, []);
    if (!adj.has(link.targetId)) adj.set(link.targetId, []);
    const w = edgeWeight(link, nodeMap);
    adj.get(link.sourceId)!.push({ target: link.targetId, weight: w, linkId: link.id });
    // Undirected for blast radius (attacker can traverse both ways)
    adj.get(link.targetId)!.push({ target: link.sourceId, weight: w, linkId: link.id });
  }
  return adj;
}

// ── Tropical Semiring Dijkstra (BlastRadius §3.1, Alg. 1) ────────
// Semiring: (ℝ≥0 ∪ {∞}, min, +, ∞, 0)

interface DijkstraResult {
  dist: Map<string, number>;
  prev: Map<string, string | null>;
}

function dijkstra(
  adj: Map<string, AdjEntry[]>,
  source: string,
  maxDist = Infinity,
): DijkstraResult {
  const dist = new Map<string, number>();
  const prev = new Map<string, string | null>();

  for (const id of adj.keys()) {
    dist.set(id, Infinity);
    prev.set(id, null);
  }
  dist.set(source, 0);

  // Simple priority queue via sorted array (sufficient for our graph sizes)
  const pq: Array<{ id: string; d: number }> = [{ id: source, d: 0 }];

  while (pq.length > 0) {
    pq.sort((a, b) => a.d - b.d);
    const { id: u, d: du } = pq.shift()!;

    if (du > (dist.get(u) ?? Infinity)) continue;
    if (du > maxDist) continue; // Early termination (BlastRadius Thm. 4.3)

    for (const { target: v, weight: w } of adj.get(u) ?? []) {
      const alt = du + w;
      if (alt < (dist.get(v) ?? Infinity)) {
        dist.set(v, alt);
        prev.set(v, u);
        pq.push({ id: v, d: alt });
      }
    }
  }

  return { dist, prev };
}

function reconstructPath(prev: Map<string, string | null>, target: string): string[] {
  const path: string[] = [];
  let current: string | null = target;
  while (current !== null) {
    path.unshift(current);
    current = prev.get(current) ?? null;
  }
  return path;
}

// ── Blast Radius (BlastRadius §4, Def. 4.1–4.2) ──────────────────

export interface BlastRadiusResult {
  source: string;
  sourceLabel: string;
  budget: number;
  reachableNodes: Array<{
    id: string;
    label: string;
    type: string;
    distance: number;
    depth: number;
    impact: number;
  }>;
  totalImpact: number;
  reachCount: number;
}

/**
 * Compute the blast radius of a compromised node.
 *
 * B(v₀, B) = {(v, δᵥ, γᵥ) : v ∈ V, d*(v₀,v) ≤ B}
 *
 * Impact score uses exponential decay: I(v₀,B) = Σ c(v)·e^{-αδ}
 * (BlastRadius Def. 4.2, Eq. 9)
 */
export function computeBlastRadius(
  graph: GraphData,
  sourceId: string,
  budget = 3.0,
  alpha = 0.5,
): BlastRadiusResult {
  const nodeMap = new Map(graph.nodes.map(n => [n.id, n]));
  const adj = buildDirectedAdj(graph, nodeMap);
  const { dist } = dijkstra(adj, sourceId, budget);

  const sourceNode = nodeMap.get(sourceId);
  const reachable: BlastRadiusResult['reachableNodes'] = [];
  let totalImpact = 0;

  // BFS for hop-count depth
  const depth = new Map<string, number>();
  depth.set(sourceId, 0);
  const bfsQueue = [sourceId];
  const bfsVisited = new Set([sourceId]);
  while (bfsQueue.length > 0) {
    const u = bfsQueue.shift()!;
    for (const { target: v } of adj.get(u) ?? []) {
      if (!bfsVisited.has(v)) {
        bfsVisited.add(v);
        depth.set(v, (depth.get(u) ?? 0) + 1);
        bfsQueue.push(v);
      }
    }
  }

  for (const [nodeId, d] of dist) {
    if (nodeId === sourceId) continue;
    if (d > budget || d === Infinity) continue;

    const node = nodeMap.get(nodeId);
    if (!node) continue;

    const criticality = nodeCriticality(node);
    const hopDepth = depth.get(nodeId) ?? 0;
    const impact = criticality * Math.exp(-alpha * hopDepth);

    totalImpact += impact;
    reachable.push({
      id: nodeId,
      label: node.label,
      type: node.type,
      distance: Math.round(d * 1000) / 1000,
      depth: hopDepth,
      impact: Math.round(impact * 1000) / 1000,
    });
  }

  reachable.sort((a, b) => b.impact - a.impact);

  return {
    source: sourceId,
    sourceLabel: sourceNode?.label ?? sourceId,
    budget,
    reachableNodes: reachable,
    totalImpact: Math.round(totalImpact * 1000) / 1000,
    reachCount: reachable.length,
  };
}

// ── Node Criticality c(v) ∈ [0, 1] ───────────────────────────────

function nodeCriticality(node: GraphNode): number {
  switch (node.type) {
    case 'actor':
      return 0.9;
    case 'campaign':
      return 0.8;
    case 'cve': {
      const cvss = node.cvss ?? 5.0;
      const exploited = node.metadata?.exploitedInWild ? 0.2 : 0;
      return Math.min(1.0, cvss / 10.0 + exploited);
    }
    case 'target':
      return 0.7;
    case 'attack':
      return 0.5;
    default:
      return 0.3;
  }
}

// ── Risk Function (BlastRadius §5.1, Def. 5.1) ───────────────────

export interface RiskAssessment {
  totalRisk: number;
  riskByActor: Array<{ actorId: string; label: string; risk: number; reachableTargets: number }>;
  riskByCVE: Array<{ cveId: string; label: string; cvss: number; riskContribution: number; exploited: boolean }>;
  topAttackPaths: AttackPath[];
}

export interface AttackPath {
  from: string;
  fromLabel: string;
  to: string;
  toLabel: string;
  distance: number;
  path: string[];
  pathLabels: string[];
  risk: number;
}

/**
 * Compute aggregate risk: risk(G) = Σ_{s∈S} Σ_{t∈T} c(t)·f(d*(s,t))
 * where f(δ) = e^{-αδ} is the exponential decay (BlastRadius Eq. 10)
 *
 * S = actors (entry points), T = targets/CVEs (crown jewels)
 */
export function computeRiskAssessment(
  graph: GraphData,
  alpha = 0.5,
): RiskAssessment {
  const nodeMap = new Map(graph.nodes.map(n => [n.id, n]));
  const adj = buildDirectedAdj(graph, nodeMap);

  // Entry points S = actors
  const entryPoints = graph.nodes.filter(n => n.type === 'actor');
  // Crown jewels T = high-value CVEs + targets
  const crownJewels = graph.nodes.filter(
    n => n.type === 'cve' || n.type === 'target'
  );

  let totalRisk = 0;
  const riskByActor: RiskAssessment['riskByActor'] = [];
  const cveRiskMap = new Map<string, number>();
  const allPaths: AttackPath[] = [];

  for (const actor of entryPoints) {
    const { dist, prev } = dijkstra(adj, actor.id);
    let actorRisk = 0;
    let reachableTargets = 0;

    for (const target of crownJewels) {
      const d = dist.get(target.id) ?? Infinity;
      if (d === Infinity) continue;

      const c = nodeCriticality(target);
      const risk = c * Math.exp(-alpha * d);
      actorRisk += risk;
      totalRisk += risk;
      reachableTargets++;

      // Track CVE risk contribution
      if (target.type === 'cve') {
        cveRiskMap.set(target.id, (cveRiskMap.get(target.id) ?? 0) + risk);
      }

      // Record attack path if significant
      if (risk > 0.1) {
        const path = reconstructPath(prev, target.id);
        if (path.length > 1 && path[0] === actor.id) {
          allPaths.push({
            from: actor.id,
            fromLabel: actor.label,
            to: target.id,
            toLabel: target.label,
            distance: Math.round(d * 1000) / 1000,
            path,
            pathLabels: path.map(id => nodeMap.get(id)?.label ?? id),
            risk: Math.round(risk * 1000) / 1000,
          });
        }
      }
    }

    riskByActor.push({
      actorId: actor.id,
      label: actor.label,
      risk: Math.round(actorRisk * 1000) / 1000,
      reachableTargets,
    });
  }

  riskByActor.sort((a, b) => b.risk - a.risk);

  // CVE risk ranking
  const riskByCVE: RiskAssessment['riskByCVE'] = [];
  for (const [cveId, risk] of cveRiskMap) {
    const node = nodeMap.get(cveId);
    if (!node) continue;
    riskByCVE.push({
      cveId,
      label: node.label,
      cvss: node.cvss ?? 0,
      riskContribution: Math.round(risk * 1000) / 1000,
      exploited: !!node.metadata?.exploitedInWild,
    });
  }
  riskByCVE.sort((a, b) => b.riskContribution - a.riskContribution);

  // Top attack paths
  allPaths.sort((a, b) => b.risk - a.risk);

  return {
    totalRisk: Math.round(totalRisk * 1000) / 1000,
    riskByActor,
    riskByCVE: riskByCVE.slice(0, 20),
    topAttackPaths: allPaths.slice(0, 15),
  };
}

// ── Betweenness Centrality (BlastRadius §8.1, Brandes' Alg.) ─────

export interface CentralityResult {
  betweenness: Array<{ id: string; label: string; type: string; centrality: number }>;
  degree: Array<{ id: string; label: string; type: string; inDegree: number; outDegree: number; total: number }>;
  chokePoints: Array<{ id: string; label: string; type: string; score: number; reason: string }>;
}

/**
 * Betweenness centrality identifies transit nodes through which
 * many attack paths flow — perfect choke points (BlastRadius §7, Remark 7.3).
 *
 * C_B(v) = Σ_{s≠v≠t} σ_st(v) / σ_st
 *
 * Uses Brandes' O(VE) algorithm.
 */
export function computeCentrality(graph: GraphData): CentralityResult {
  const nodeMap = new Map(graph.nodes.map(n => [n.id, n]));
  const nodeIds = graph.nodes.map(n => n.id);
  const n = nodeIds.length;

  // Build adjacency (undirected for betweenness)
  const adj = new Map<string, string[]>();
  const inDeg = new Map<string, number>();
  const outDeg = new Map<string, number>();

  for (const id of nodeIds) {
    adj.set(id, []);
    inDeg.set(id, 0);
    outDeg.set(id, 0);
  }
  for (const link of graph.links) {
    if (adj.has(link.sourceId) && adj.has(link.targetId)) {
      adj.get(link.sourceId)!.push(link.targetId);
      adj.get(link.targetId)!.push(link.sourceId);
      outDeg.set(link.sourceId, (outDeg.get(link.sourceId) ?? 0) + 1);
      inDeg.set(link.targetId, (inDeg.get(link.targetId) ?? 0) + 1);
    }
  }

  // Brandes' algorithm
  const CB = new Map<string, number>();
  for (const id of nodeIds) CB.set(id, 0);

  for (const s of nodeIds) {
    const stack: string[] = [];
    const pred = new Map<string, string[]>();
    const sigma = new Map<string, number>();
    const dist = new Map<string, number>();
    const delta = new Map<string, number>();

    for (const id of nodeIds) {
      pred.set(id, []);
      sigma.set(id, 0);
      dist.set(id, -1);
      delta.set(id, 0);
    }
    sigma.set(s, 1);
    dist.set(s, 0);

    const queue = [s];
    while (queue.length > 0) {
      const v = queue.shift()!;
      stack.push(v);
      const dv = dist.get(v)!;

      for (const w of adj.get(v) ?? []) {
        if (dist.get(w)! < 0) {
          queue.push(w);
          dist.set(w, dv + 1);
        }
        if (dist.get(w) === dv + 1) {
          sigma.set(w, sigma.get(w)! + sigma.get(v)!);
          pred.get(w)!.push(v);
        }
      }
    }

    while (stack.length > 0) {
      const w = stack.pop()!;
      for (const v of pred.get(w) ?? []) {
        const contribution = (sigma.get(v)! / sigma.get(w)!) * (1 + delta.get(w)!);
        delta.set(v, delta.get(v)! + contribution);
      }
      if (w !== s) {
        CB.set(w, CB.get(w)! + delta.get(w)!);
      }
    }
  }

  // Normalize
  const normFactor = n > 2 ? 1 / ((n - 1) * (n - 2)) : 1;
  const betweenness = Array.from(CB.entries())
    .map(([id, raw]) => ({
      id,
      label: nodeMap.get(id)?.label ?? id,
      type: nodeMap.get(id)?.type ?? 'unknown',
      centrality: Math.round(raw * normFactor * 10000) / 10000,
    }))
    .sort((a, b) => b.centrality - a.centrality)
    .slice(0, 20);

  // Degree centrality
  const degree = nodeIds
    .map(id => ({
      id,
      label: nodeMap.get(id)?.label ?? id,
      type: nodeMap.get(id)?.type ?? 'unknown',
      inDegree: inDeg.get(id) ?? 0,
      outDegree: outDeg.get(id) ?? 0,
      total: (inDeg.get(id) ?? 0) + (outDeg.get(id) ?? 0),
    }))
    .sort((a, b) => b.total - a.total)
    .slice(0, 20);

  // Choke points: high betweenness + connects different node types
  // Analogous to dominators in BlastRadius §7
  const chokePoints: CentralityResult['chokePoints'] = [];
  for (const bc of betweenness.slice(0, 10)) {
    if (bc.centrality < 0.001) continue;
    const neighbors = adj.get(bc.id) ?? [];
    const neighborTypes = new Set(neighbors.map(id => nodeMap.get(id)?.type ?? 'unknown'));

    let reason = 'High betweenness centrality';
    if (neighborTypes.size >= 3) {
      reason += ` — bridges ${neighborTypes.size} node types (structural bottleneck)`;
    } else if (bc.type === 'cve' && (nodeMap.get(bc.id)?.metadata?.exploitedInWild)) {
      reason += ' — actively exploited CVE on critical path';
    }

    chokePoints.push({
      id: bc.id,
      label: bc.label,
      type: bc.type,
      score: bc.centrality,
      reason,
    });
  }

  return { betweenness, degree, chokePoints };
}

// ── Defense Optimization (BlastRadius §5, Greedy Submodular) ──────

export interface DefenseRecommendation {
  priority: number;
  nodeId: string;
  label: string;
  type: string;
  action: string;
  riskReduction: number;
  rationale: string;
}

/**
 * Greedy defense optimization with (1 - 1/e) approximation guarantee.
 * At each step, select the node whose removal maximally reduces risk.
 * (BlastRadius Thm. 5.5, Corollary 5.7)
 *
 * Φ(D) = risk(G) - risk(G \ D) is monotone submodular,
 * so greedy achieves ≥ 63% of optimal.
 */
export function computeDefenseRecommendations(
  graph: GraphData,
  k = 10,
  alpha = 0.5,
): DefenseRecommendation[] {
  const nodeMap = new Map(graph.nodes.map(n => [n.id, n]));

  // Compute baseline risk
  const baselineRisk = computeRiskAssessment(graph, alpha);
  if (baselineRisk.totalRisk === 0) return [];

  const recommendations: DefenseRecommendation[] = [];
  const removed = new Set<string>();

  for (let i = 0; i < k; i++) {
    let bestNodeId = '';
    let bestReduction = 0;

    // Evaluate marginal gain of removing each candidate node
    const candidates = graph.nodes.filter(
      n => !removed.has(n.id) && (n.type === 'cve' || n.type === 'target')
    );

    for (const candidate of candidates) {
      // Create graph without this node and previously removed nodes
      const testRemoved = new Set([...removed, candidate.id]);
      const testGraph: GraphData = {
        nodes: graph.nodes.filter(n => !testRemoved.has(n.id)),
        links: graph.links.filter(
          l => !testRemoved.has(l.sourceId) && !testRemoved.has(l.targetId)
        ),
      };

      const testRisk = computeRiskAssessment(testGraph, alpha);
      const reduction = baselineRisk.totalRisk - testRisk.totalRisk;

      if (reduction > bestReduction) {
        bestReduction = reduction;
        bestNodeId = candidate.id;
      }
    }

    if (!bestNodeId || bestReduction <= 0) break;

    const node = nodeMap.get(bestNodeId)!;
    removed.add(bestNodeId);

    const action = node.type === 'cve'
      ? (node.metadata?.patchAvailable ? 'Apply patch' : 'Apply mitigation / virtual patch')
      : 'Harden target / restrict access';

    const rationale = node.type === 'cve'
      ? `CVSS ${node.cvss ?? '?'}, ${node.metadata?.exploitedInWild ? 'actively exploited' : 'not yet exploited'}. Removing disconnects ${Math.round(bestReduction / baselineRisk.totalRisk * 100)}% of attack surface.`
      : `Vendor/target node connecting multiple CVEs. Hardening reduces ${Math.round(bestReduction / baselineRisk.totalRisk * 100)}% of attack surface.`;

    recommendations.push({
      priority: i + 1,
      nodeId: bestNodeId,
      label: node.label,
      type: node.type,
      action,
      riskReduction: Math.round(bestReduction * 1000) / 1000,
      rationale,
    });
  }

  return recommendations;
}

// ── Graph Metrics (basic stats) ───────────────────────────────────

export interface GraphMetrics {
  totalNodes: number;
  totalLinks: number;
  avgDegree: number;
  maxDegree: { node: string; degree: number };
  components: number;
  density: number;
  nodeTypeDistribution: Record<string, number>;
  linkTypeDistribution: Record<string, number>;
}

export function analyzeGraph(graph: GraphData): GraphMetrics {
  const undirAdj = new Map<string, Set<string>>();
  for (const node of graph.nodes) undirAdj.set(node.id, new Set());
  for (const link of graph.links) {
    if (!undirAdj.has(link.sourceId)) undirAdj.set(link.sourceId, new Set());
    if (!undirAdj.has(link.targetId)) undirAdj.set(link.targetId, new Set());
    undirAdj.get(link.sourceId)!.add(link.targetId);
    undirAdj.get(link.targetId)!.add(link.sourceId);
  }

  let maxDegree = { node: '', degree: 0 };
  let totalDegree = 0;
  for (const [nodeId, neighbors] of undirAdj) {
    const deg = neighbors.size;
    totalDegree += deg;
    if (deg > maxDegree.degree) maxDegree = { node: nodeId, degree: deg };
  }

  const n = undirAdj.size;
  const avgDegree = n > 0 ? totalDegree / n : 0;
  const density = n > 1 ? graph.links.length / (n * (n - 1)) : 0;

  // Connected components (BFS)
  const visited = new Set<string>();
  let components = 0;
  for (const nodeId of undirAdj.keys()) {
    if (visited.has(nodeId)) continue;
    components++;
    const queue = [nodeId];
    while (queue.length > 0) {
      const current = queue.shift()!;
      if (visited.has(current)) continue;
      visited.add(current);
      for (const neighbor of undirAdj.get(current) ?? []) {
        if (!visited.has(neighbor)) queue.push(neighbor);
      }
    }
  }

  // Type distributions
  const nodeTypeDistribution: Record<string, number> = {};
  for (const node of graph.nodes) {
    nodeTypeDistribution[node.type] = (nodeTypeDistribution[node.type] ?? 0) + 1;
  }
  const linkTypeDistribution: Record<string, number> = {};
  for (const link of graph.links) {
    linkTypeDistribution[link.type] = (linkTypeDistribution[link.type] ?? 0) + 1;
  }

  return {
    totalNodes: graph.nodes.length,
    totalLinks: graph.links.length,
    avgDegree: Math.round(avgDegree * 100) / 100,
    maxDegree,
    components,
    density: Math.round(density * 10000) / 10000,
    nodeTypeDistribution,
    linkTypeDistribution,
  };
}

// ── Full Analysis Report ──────────────────────────────────────────

export interface FullAnalysis {
  metrics: GraphMetrics;
  risk: RiskAssessment;
  centrality: CentralityResult;
  defenseRecommendations: DefenseRecommendation[];
  methodology: {
    framework: string;
    semiring: string;
    decayFunction: string;
    decayAlpha: number;
    guarantees: string[];
  };
}

export function computeFullAnalysis(graph: GraphData, alpha = 0.5): FullAnalysis {
  return {
    metrics: analyzeGraph(graph),
    risk: computeRiskAssessment(graph, alpha),
    centrality: computeCentrality(graph),
    defenseRecommendations: computeDefenseRecommendations(graph, 10, alpha),
    methodology: {
      framework: 'BlastRadius Algebraic Framework (Sotomayor, BASE4 Security, 2026)',
      semiring: 'Tropical semiring T = (ℝ≥0 ∪ {∞}, min, +, ∞, 0) for shortest attack paths',
      decayFunction: `f(δ) = e^{-${alpha}δ} (exponential decay, log-convex)`,
      decayAlpha: alpha,
      guarantees: [
        'Dijkstra correctness over right-monotone semirings (Thm. 3.3)',
        'Greedy defense: (1 - 1/e) ≈ 63% approximation ratio (Cor. 5.7, Nemhauser-Wolsey-Fisher)',
        'Submodularity of risk reduction under log-convex decay (Thm. 5.5)',
        'Blast radius in O((|V|+|E|)·log|V|) with early termination (Thm. 4.3)',
        'Betweenness centrality via Brandes\' O(|V|·|E|) algorithm',
      ],
    },
  };
}
