import { Hono } from 'hono';
import { getDb } from '../db/client.js';
import { geoEvents } from '../db/schema.js';
import { eq, and } from 'drizzle-orm';

const app = new Hono();

// GET / - List all geo events with optional filters
app.get('/', (c) => {
  const db = getDb();
  try {
    const severity = c.req.query('severity');
    const category = c.req.query('category');

    const conditions: ReturnType<typeof eq>[] = [];

    if (severity) {
      conditions.push(eq(geoEvents.severity, severity));
    }

    if (category) {
      conditions.push(eq(geoEvents.category, category));
    }

    const whereClause = conditions.length > 0 ? and(...conditions) : undefined;

    const results = db
      .select()
      .from(geoEvents)
      .where(whereClause)
      .all();

    return c.json({ data: results });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return c.json({ error: 'Failed to fetch geo events', detail: message }, 500);
  }
});

export default app;
