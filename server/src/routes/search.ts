import { Hono } from 'hono';
import { getDb } from '../db/client.js';
import { cves, threatActors, campaigns, timelineEvents } from '../db/schema.js';
import { like, or } from 'drizzle-orm';

const app = new Hono();

// GET /?q= - Full-text search across CVEs, actors, campaigns, and timeline events
app.get('/', (c) => {
  const db = getDb();
  try {
    const q = c.req.query('q');

    if (!q || q.trim() === '') {
      return c.json({
        error: 'Missing required query parameter: q',
      }, 400);
    }

    const searchPattern = `%${q}%`;

    // Search CVEs (id, product, description)
    const cveResults = db
      .select()
      .from(cves)
      .where(
        or(
          like(cves.id, searchPattern),
          like(cves.product, searchPattern),
          like(cves.description, searchPattern),
        ),
      )
      .limit(50)
      .all();

    // Search actors (id, label, description)
    const actorResults = db
      .select()
      .from(threatActors)
      .where(
        or(
          like(threatActors.id, searchPattern),
          like(threatActors.label, searchPattern),
          like(threatActors.description, searchPattern),
        ),
      )
      .limit(50)
      .all();

    // Search campaigns (name, description)
    const campaignResults = db
      .select()
      .from(campaigns)
      .where(
        or(
          like(campaigns.name, searchPattern),
          like(campaigns.description, searchPattern),
        ),
      )
      .limit(50)
      .all();

    // Search timeline events (title, description)
    const timelineResults = db
      .select()
      .from(timelineEvents)
      .where(
        or(
          like(timelineEvents.title, searchPattern),
          like(timelineEvents.description, searchPattern),
        ),
      )
      .limit(50)
      .all();

    return c.json({
      data: {
        cves: cveResults,
        actors: actorResults,
        campaigns: campaignResults,
        timeline: timelineResults,
      },
      query: q,
      counts: {
        cves: cveResults.length,
        actors: actorResults.length,
        campaigns: campaignResults.length,
        timeline: timelineResults.length,
        total: cveResults.length + actorResults.length + campaignResults.length + timelineResults.length,
      },
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return c.json({ error: 'Search failed', detail: message }, 500);
  }
});

export default app;
