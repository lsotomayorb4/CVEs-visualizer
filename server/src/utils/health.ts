import { getDb } from '../db/client.js';
import {
  cves,
  threatActors,
  timelineEvents,
  campaigns,
  geoEvents,
  updateLogs,
} from '../db/schema.js';
import { count, desc } from 'drizzle-orm';
import type { HealthStatus } from 'shared';

const startTime = Date.now();

export async function getHealthStatus(): Promise<HealthStatus> {
  try {
    const db = getDb();
    const [cveCount] = db.select({ count: count() }).from(cves).all();
    const [actorCount] = db.select({ count: count() }).from(threatActors).all();
    const [eventCount] = db.select({ count: count() }).from(timelineEvents).all();
    const [campaignCount] = db.select({ count: count() }).from(campaigns).all();
    const [geoCount] = db.select({ count: count() }).from(geoEvents).all();

    const lastLog = db
      .select()
      .from(updateLogs)
      .orderBy(desc(updateLogs.timestamp))
      .limit(1)
      .all();

    return {
      status: 'ok',
      uptime: Date.now() - startTime,
      db: true,
      lastUpdate: lastLog[0]?.timestamp ?? null,
      counts: {
        cves: cveCount.count,
        actors: actorCount.count,
        events: eventCount.count,
        campaigns: campaignCount.count,
        geoEvents: geoCount.count,
      },
    };
  } catch {
    return {
      status: 'error',
      uptime: Date.now() - startTime,
      db: false,
      lastUpdate: null,
      counts: { cves: 0, actors: 0, events: 0, campaigns: 0, geoEvents: 0 },
    };
  }
}
