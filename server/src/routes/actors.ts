import { Hono } from 'hono';
import { getDb } from '../db/client.js';
import { threatActors } from '../db/schema.js';
import { eq, and } from 'drizzle-orm';

const app = new Hono();

// GET / - List all threat actors with optional filters
app.get('/', (c) => {
  const db = getDb();
  try {
    const active = c.req.query('active');
    const origin = c.req.query('origin');

    const conditions: ReturnType<typeof eq>[] = [];

    if (active !== undefined && active !== null && active !== '') {
      const boolVal = active === 'true' || active === '1';
      conditions.push(eq(threatActors.active, boolVal));
    }

    if (origin) {
      conditions.push(eq(threatActors.origin, origin));
    }

    const whereClause = conditions.length > 0 ? and(...conditions) : undefined;

    const results = db
      .select()
      .from(threatActors)
      .where(whereClause)
      .all();

    return c.json({ data: results });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return c.json({ error: 'Failed to fetch threat actors', detail: message }, 500);
  }
});

// GET /:id - Get single actor by ID
app.get('/:id', (c) => {
  const db = getDb();
  try {
    const id = c.req.param('id');
    const result = db
      .select()
      .from(threatActors)
      .where(eq(threatActors.id, id))
      .all();

    if (result.length === 0) {
      return c.json({ error: 'Threat actor not found' }, 404);
    }

    return c.json({ data: result[0] });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return c.json({ error: 'Failed to fetch threat actor', detail: message }, 500);
  }
});

export default app;
