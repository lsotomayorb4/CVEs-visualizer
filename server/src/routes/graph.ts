import { Hono } from 'hono';
import { buildGraph } from '../graph/builder.js';

const app = new Hono();

// GET / - Return full graph data with nodes and links
app.get('/', (c) => {
  try {
    const graph = buildGraph();
    return c.json(graph);
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return c.json({ error: 'Failed to build graph data', detail: message }, 500);
  }
});

export default app;
