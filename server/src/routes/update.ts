import { Hono } from 'hono';
import { getDb } from '../db/client.js';
import { updateLogs } from '../db/schema.js';
import { desc } from 'drizzle-orm';

const app = new Hono();

// POST / - Trigger manual update
app.post('/', async (c) => {
  try {
    // Dynamically import the scheduler's runUpdate function.
    // If the ingestion module does not exist yet, return a meaningful error.
    let runUpdate: () => Promise<unknown>;
    try {
      const scheduler = await import('../ingestion/scheduler.js');
      runUpdate = scheduler.runUpdate;
    } catch {
      return c.json(
        {
          error: 'Ingestion scheduler module not available',
          detail: 'The ingestion/scheduler module has not been set up yet.',
        },
        501,
      );
    }

    const result = await runUpdate();

    return c.json({ data: result });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return c.json({ error: 'Failed to trigger update', detail: message }, 500);
  }
});

// GET /status - Return the latest update log entry
app.get('/status', (c) => {
  const db = getDb();
  try {
    const result = db
      .select()
      .from(updateLogs)
      .orderBy(desc(updateLogs.timestamp))
      .limit(1)
      .all();

    if (result.length === 0) {
      return c.json({ data: null, message: 'No updates have been performed yet' });
    }

    return c.json({ data: result[0] });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return c.json({ error: 'Failed to fetch update status', detail: message }, 500);
  }
});

// GET /history - Return the last 20 update log entries
app.get('/history', (c) => {
  const db = getDb();
  try {
    const results = db
      .select()
      .from(updateLogs)
      .orderBy(desc(updateLogs.timestamp))
      .limit(20)
      .all();

    return c.json({ data: results });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return c.json({ error: 'Failed to fetch update history', detail: message }, 500);
  }
});

export default app;
