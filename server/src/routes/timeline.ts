import { Hono } from 'hono';
import { getDb } from '../db/client.js';
import { timelineEvents } from '../db/schema.js';
import { eq, desc, and, count } from 'drizzle-orm';

const app = new Hono();

// GET / - List timeline events sorted by date desc, with optional filters and pagination
app.get('/', (c) => {
  const db = getDb();
  try {
    const severity = c.req.query('severity');
    const category = c.req.query('category');
    const page = parseInt(c.req.query('page') || '1', 10);
    const pageSize = parseInt(c.req.query('pageSize') || '50', 10);

    const conditions: ReturnType<typeof eq>[] = [];

    if (severity) {
      conditions.push(eq(timelineEvents.severity, severity));
    }

    if (category) {
      conditions.push(eq(timelineEvents.category, category));
    }

    const whereClause = conditions.length > 0 ? and(...conditions) : undefined;

    // Get total count
    const [totalResult] = db
      .select({ count: count() })
      .from(timelineEvents)
      .where(whereClause)
      .all();

    const total = totalResult.count;
    const offset = (page - 1) * pageSize;

    // Get paginated results sorted by date desc
    const results = db
      .select()
      .from(timelineEvents)
      .where(whereClause)
      .orderBy(desc(timelineEvents.date))
      .limit(pageSize)
      .offset(offset)
      .all();

    return c.json({
      data: results,
      total,
      page,
      pageSize,
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return c.json({ error: 'Failed to fetch timeline events', detail: message }, 500);
  }
});

export default app;
