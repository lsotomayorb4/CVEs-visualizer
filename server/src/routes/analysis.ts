import { Hono } from 'hono';
import { buildGraph } from '../graph/builder.js';
import {
  computeFullAnalysis,
  computeBlastRadius,
  computeRiskAssessment,
  computeCentrality,
  computeDefenseRecommendations,
  analyzeGraph,
} from '../graph/analyzer.js';

const app = new Hono();

// GET / — Full analysis report (BlastRadius framework)
app.get('/', (c) => {
  try {
    const graph = buildGraph();
    const alpha = parseFloat(c.req.query('alpha') ?? '0.5');
    const analysis = computeFullAnalysis(graph, alpha);
    return c.json({ data: analysis });
  } catch (error) {
    return c.json({ error: 'Analysis failed', detail: String(error) }, 500);
  }
});

// GET /metrics — Graph structure metrics only
app.get('/metrics', (c) => {
  try {
    const graph = buildGraph();
    return c.json({ data: analyzeGraph(graph) });
  } catch (error) {
    return c.json({ error: 'Metrics failed', detail: String(error) }, 500);
  }
});

// GET /risk — Risk assessment (attack paths, risk by actor/CVE)
app.get('/risk', (c) => {
  try {
    const graph = buildGraph();
    const alpha = parseFloat(c.req.query('alpha') ?? '0.5');
    return c.json({ data: computeRiskAssessment(graph, alpha) });
  } catch (error) {
    return c.json({ error: 'Risk assessment failed', detail: String(error) }, 500);
  }
});

// GET /centrality — Betweenness + degree centrality
app.get('/centrality', (c) => {
  try {
    const graph = buildGraph();
    return c.json({ data: computeCentrality(graph) });
  } catch (error) {
    return c.json({ error: 'Centrality failed', detail: String(error) }, 500);
  }
});

// GET /blast-radius/:nodeId — Blast radius from a specific node
app.get('/blast-radius/:nodeId', (c) => {
  try {
    const graph = buildGraph();
    const nodeId = c.req.param('nodeId');
    const budget = parseFloat(c.req.query('budget') ?? '3.0');
    const alpha = parseFloat(c.req.query('alpha') ?? '0.5');

    const nodeExists = graph.nodes.some(n => n.id === nodeId);
    if (!nodeExists) {
      return c.json({ error: `Node '${nodeId}' not found in graph` }, 404);
    }

    return c.json({ data: computeBlastRadius(graph, nodeId, budget, alpha) });
  } catch (error) {
    return c.json({ error: 'Blast radius failed', detail: String(error) }, 500);
  }
});

// GET /defense — Defense optimization recommendations
app.get('/defense', (c) => {
  try {
    const graph = buildGraph();
    const k = parseInt(c.req.query('k') ?? '10');
    const alpha = parseFloat(c.req.query('alpha') ?? '0.5');
    return c.json({ data: computeDefenseRecommendations(graph, k, alpha) });
  } catch (error) {
    return c.json({ error: 'Defense optimization failed', detail: String(error) }, 500);
  }
});

export default app;
