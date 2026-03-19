import { Hono } from 'hono';
import { getDb } from '../db/client.js';
import { campaigns } from '../db/schema.js';
import { eq, and } from 'drizzle-orm';

const app = new Hono();

// GET / - List campaigns with optional filters
app.get('/', (c) => {
  const db = getDb();
  try {
    const active = c.req.query('active');
    const severity = c.req.query('severity');

    const conditions: ReturnType<typeof eq>[] = [];

    if (active !== undefined && active !== null && active !== '') {
      const boolVal = active === 'true' || active === '1';
      conditions.push(eq(campaigns.active, boolVal));
    }

    if (severity) {
      conditions.push(eq(campaigns.severity, severity));
    }

    const whereClause = conditions.length > 0 ? and(...conditions) : undefined;

    const results = db
      .select()
      .from(campaigns)
      .where(whereClause)
      .all();

    return c.json({ data: results });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return c.json({ error: 'Failed to fetch campaigns', detail: message }, 500);
  }
});

// GET /:id - Get single campaign by ID
app.get('/:id', (c) => {
  const db = getDb();
  try {
    const id = c.req.param('id');
    const result = db
      .select()
      .from(campaigns)
      .where(eq(campaigns.id, id))
      .all();

    if (result.length === 0) {
      return c.json({ error: 'Campaign not found' }, 404);
    }

    return c.json({ data: result[0] });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return c.json({ error: 'Failed to fetch campaign', detail: message }, 500);
  }
});

export default app;
