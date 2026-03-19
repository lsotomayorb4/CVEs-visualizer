import { Hono } from 'hono';
import { getDb } from '../db/client.js';
import {
  cves,
  threatActors,
  campaigns,
  geoEvents,
  graphLinks,
  timelineEvents,
  updateLogs,
} from '../db/schema.js';
import { eq, desc, count, sql } from 'drizzle-orm';

const app = new Hono();

// GET / - Return DashboardStats with counts, last update, and computed threat level
app.get('/', (c) => {
  const db = getDb();
  try {
    // Total CVEs
    const [totalCVEsResult] = db.select({ count: count() }).from(cves).all();
    const totalCVEs = totalCVEsResult.count;

    // Critical CVEs
    const [criticalCVEsResult] = db
      .select({ count: count() })
      .from(cves)
      .where(eq(cves.severity, 'CRITICAL'))
      .all();
    const criticalCVEs = criticalCVEsResult.count;

    // Exploited in wild
    const [exploitedResult] = db
      .select({ count: count() })
      .from(cves)
      .where(eq(cves.exploitedInWild, true))
      .all();
    const exploitedInWild = exploitedResult.count;

    // Active actors
    const [activeActorsResult] = db
      .select({ count: count() })
      .from(threatActors)
      .where(eq(threatActors.active, true))
      .all();
    const activeActors = activeActorsResult.count;

    // Active campaigns
    const [activeCampaignsResult] = db
      .select({ count: count() })
      .from(campaigns)
      .where(eq(campaigns.active, true))
      .all();
    const activeCampaigns = activeCampaignsResult.count;

    // Geo events count
    const [geoEventsResult] = db.select({ count: count() }).from(geoEvents).all();
    const geoEventCount = geoEventsResult.count;

    // Graph nodes: count of distinct IDs across actors, cves, campaigns, plus virtual nodes from links
    const allActorIds = db.select({ id: threatActors.id }).from(threatActors).all();
    const allCveIds = db.select({ id: cves.id }).from(cves).all();
    const allCampaignIds = db.select({ id: campaigns.id }).from(campaigns).all();
    const allLinks = db.select().from(graphLinks).all();

    const nodeIds = new Set<string>();
    for (const a of allActorIds) nodeIds.add(a.id);
    for (const cv of allCveIds) nodeIds.add(cv.id);
    for (const ca of allCampaignIds) nodeIds.add(ca.id);
    for (const link of allLinks) {
      nodeIds.add(link.sourceId);
      nodeIds.add(link.targetId);
    }
    const graphNodes = nodeIds.size;

    // Graph links count
    const [graphLinksResult] = db.select({ count: count() }).from(graphLinks).all();
    const graphLinkCount = graphLinksResult.count;

    // Last update
    const lastLog = db
      .select()
      .from(updateLogs)
      .orderBy(desc(updateLogs.timestamp))
      .limit(1)
      .all();
    const lastUpdate = lastLog.length > 0 ? lastLog[0].timestamp : null;

    // Compute threat level based on data
    const threatLevel = computeThreatLevel(criticalCVEs, exploitedInWild, activeActors, activeCampaigns);

    return c.json({
      data: {
        totalCVEs,
        criticalCVEs,
        exploitedInWild,
        activeActors,
        activeCampaigns,
        geoEvents: geoEventCount,
        graphNodes,
        graphLinks: graphLinkCount,
        lastUpdate,
        threatLevel,
      },
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return c.json({ error: 'Failed to compute dashboard stats', detail: message }, 500);
  }
});

/**
 * Compute an overall threat level based on counts.
 * CRITICAL: many critical CVEs exploited in wild + many active campaigns
 * HIGH: several critical CVEs or active actors
 * MEDIUM: moderate activity
 * LOW: minimal threats
 */
function computeThreatLevel(
  criticalCVEs: number,
  exploitedInWild: number,
  activeActors: number,
  activeCampaigns: number,
): 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' {
  const score =
    criticalCVEs * 3 +
    exploitedInWild * 5 +
    activeActors * 2 +
    activeCampaigns * 4;

  if (score >= 50) return 'CRITICAL';
  if (score >= 25) return 'HIGH';
  if (score >= 10) return 'MEDIUM';
  return 'LOW';
}

export default app;
