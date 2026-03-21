import cron from 'node-cron';
import { logger } from '../utils/logger.js';
import { getDb, saveDatabase } from '../db/client.js';
import {
  cves,
  threatActors,
  geoEvents,
  timelineEvents,
  campaigns,
  graphLinks,
  updateLogs,
} from '../db/schema.js';
import { eq } from 'drizzle-orm';
import { fetchNvdCves } from './nvd.js';
import { fetchCisaKev } from './cisa-kev.js';
import { fetchAIIntel } from './ai-intel.js';
import { normalizeData } from './normalizer.js';
import type { UpdateResult } from 'shared';

// ── Helpers ─────────────────────────────────────────────────────

function getLast48hRange(): { pubStartDate: string; pubEndDate: string } {
  const now = new Date();
  const start = new Date(now.getTime() - 48 * 60 * 60 * 1000);
  return {
    pubStartDate: start.toISOString(),
    pubEndDate: now.toISOString(),
  };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// ── Main update pipeline ────────────────────────────────────────

export async function runUpdate(): Promise<UpdateResult> {
  const db = getDb();
  const startTime = Date.now();
  const errors: string[] = [];

  logger.info('=== Starting threat intelligence update pipeline ===');

  // ── Step 1: Fetch NVD CVEs (last 48 hours) ────────────────────
  let nvdCves: Awaited<ReturnType<typeof fetchNvdCves>> = [];
  try {
    logger.info('Step 1/6: Fetching NVD CVEs');
    const range = getLast48hRange();
    nvdCves = await fetchNvdCves({
      pubStartDate: range.pubStartDate,
      pubEndDate: range.pubEndDate,
    });
    logger.info({ count: nvdCves.length }, 'NVD CVEs fetched');
  } catch (error) {
    const msg = `NVD fetch failed: ${error instanceof Error ? error.message : String(error)}`;
    logger.error(msg);
    errors.push(msg);
  }

  // ── Step 2: Fetch CISA KEV ────────────────────────────────────
  let kevCveIds = new Set<string>();
  try {
    logger.info('Step 2/6: Fetching CISA KEV');
    const kevResult = await fetchCisaKev();
    kevCveIds = kevResult.kevCveIds;
    logger.info({ kevCount: kevCveIds.size }, 'CISA KEV fetched');
  } catch (error) {
    const msg = `CISA KEV fetch failed: ${error instanceof Error ? error.message : String(error)}`;
    logger.error(msg);
    errors.push(msg);
  }

  // ── Step 3: Fetch Claude intel ────────────────────────────────
  let aiIntel: Awaited<ReturnType<typeof fetchAIIntel>> = null;
  try {
    logger.info('Step 3/6: Fetching AI intelligence');
    aiIntel = await fetchAIIntel();
    if (aiIntel) {
      logger.info('AI intel fetched successfully');
    } else {
      logger.warn('AI intel returned null (skipped or failed)');
    }
  } catch (error) {
    const msg = `AI intel fetch failed: ${error instanceof Error ? error.message : String(error)}`;
    logger.error(msg);
    errors.push(msg);
  }

  // ── Step 4: Normalize and merge ───────────────────────────────
  logger.info('Step 4/6: Normalizing data');
  const normalized = normalizeData({
    nvdCves,
    kevCveIds,
    aiIntel,
  });

  // ── Step 5: Insert new data into DB ───────────────────────────
  logger.info('Step 5/6: Inserting data into database');

  let newCveCount = 0;
  let newEventCount = 0;
  let newActorCount = 0;

  try {
    // Insert CVEs (upsert: skip existing)
    for (const cve of normalized.cves) {
      try {
        db.insert(cves)
          .values({
            id: cve.id,
            cvss: cve.cvss,
            severity: cve.severity,
            product: cve.product,
            vendor: cve.vendor,
            description: cve.description,
            exploitedInWild: cve.exploitedInWild,
            patchAvailable: cve.patchAvailable,
            datePublished: cve.datePublished,
            dateAdded: cve.dateAdded,
            attackVector: cve.attackVector,
            cweId: cve.cweId,
            references: cve.references,
            source: cve.source,
          })
          .onConflictDoUpdate({
            target: cves.id,
            set: {
              cvss: cve.cvss,
              severity: cve.severity,
              product: cve.product,
              vendor: cve.vendor,
              description: cve.description,
              exploitedInWild: cve.exploitedInWild,
              patchAvailable: cve.patchAvailable,
              attackVector: cve.attackVector,
              cweId: cve.cweId,
              references: cve.references,
            },
          })
          .run();
        newCveCount++;
      } catch (error) {
        logger.debug(
          { cveId: cve.id, error: error instanceof Error ? error.message : String(error) },
          'Failed to insert CVE',
        );
      }
    }

    // Insert GeoEvents
    for (const event of normalized.geoEvents) {
      try {
        db.insert(geoEvents)
          .values({
            id: event.id,
            lat: event.lat,
            lng: event.lng,
            label: event.label,
            severity: event.severity,
            detail: event.detail,
            date: event.date,
            category: event.category,
            actors: event.actors,
            cves: event.cves,
            source: event.source,
            dateAdded: event.dateAdded,
          })
          .onConflictDoNothing()
          .run();
        newEventCount++;
      } catch (error) {
        logger.debug(
          { eventId: event.id, error: error instanceof Error ? error.message : String(error) },
          'Failed to insert geo event',
        );
      }
    }

    // Insert TimelineEvents
    for (const event of normalized.timelineEvents) {
      try {
        db.insert(timelineEvents)
          .values({
            date: event.date,
            title: event.title,
            description: event.description,
            severity: event.severity,
            category: event.category,
            relatedCVEs: event.relatedCVEs,
            relatedActors: event.relatedActors,
            source: event.source,
            dateAdded: event.dateAdded,
          })
          .run();
        newEventCount++;
      } catch (error) {
        logger.debug(
          { title: event.title, error: error instanceof Error ? error.message : String(error) },
          'Failed to insert timeline event',
        );
      }
    }

    // Insert Campaigns (upsert)
    for (const campaign of normalized.campaigns) {
      try {
        db.insert(campaigns)
          .values({
            id: campaign.id,
            name: campaign.name,
            actors: campaign.actors,
            targets: campaign.targets,
            cves: campaign.cves,
            techniques: campaign.techniques,
            description: campaign.description,
            startDate: campaign.startDate,
            severity: campaign.severity,
            active: campaign.active,
            source: campaign.source,
            dateAdded: campaign.dateAdded,
          })
          .onConflictDoUpdate({
            target: campaigns.id,
            set: {
              name: campaign.name,
              actors: campaign.actors,
              targets: campaign.targets,
              techniques: campaign.techniques,
              description: campaign.description,
              active: campaign.active,
            },
          })
          .run();
      } catch (error) {
        logger.debug(
          { campaignId: campaign.id, error: error instanceof Error ? error.message : String(error) },
          'Failed to insert campaign',
        );
      }
    }

    // Insert ThreatActors (upsert)
    for (const actor of normalized.threatActors) {
      if (!actor.id || !actor.label) continue;
      try {
        db.insert(threatActors)
          .values({
            id: actor.id!,
            label: actor.label!,
            origin: actor.origin ?? 'Unknown',
            lat: actor.lat ?? 0,
            lng: actor.lng ?? 0,
            color: actor.color ?? '#ef4444',
            ttps: actor.ttps ?? [],
            description: actor.description ?? '',
            active: actor.active ?? true,
            lastSeen: actor.lastSeen ?? new Date().toISOString(),
            source: actor.source ?? 'claude',
            dateAdded: actor.dateAdded ?? new Date().toISOString(),
          })
          .onConflictDoUpdate({
            target: threatActors.id,
            set: {
              active: actor.active ?? true,
              lastSeen: actor.lastSeen ?? new Date().toISOString(),
              description: actor.description ?? '',
              ttps: actor.ttps ?? [],
            },
          })
          .run();
        newActorCount++;
      } catch (error) {
        logger.debug(
          { actorId: actor.id, error: error instanceof Error ? error.message : String(error) },
          'Failed to insert threat actor',
        );
      }
    }

    // Insert GraphLinks
    for (const link of normalized.graphLinks) {
      try {
        db.insert(graphLinks)
          .values({
            sourceId: link.sourceId,
            targetId: link.targetId,
            label: link.label,
            type: link.type,
            confidence: link.confidence,
            dateAdded: link.dateAdded,
            source: link.source,
          })
          .run();
      } catch (error) {
        logger.debug(
          { link, error: error instanceof Error ? error.message : String(error) },
          'Failed to insert graph link',
        );
      }
    }
  } catch (error) {
    const msg = `DB insertion failed: ${error instanceof Error ? error.message : String(error)}`;
    logger.error(msg);
    errors.push(msg);
  }

  // Persist in-memory database to disk after inserts
  saveDatabase();

  // ── Step 6: Log results ───────────────────────────────────────
  const durationMs = Date.now() - startTime;
  const success = errors.length === 0;
  const summary = success
    ? `Update complete: ${newCveCount} CVEs, ${newEventCount} events, ${newActorCount} actors`
    : `Update completed with ${errors.length} error(s): ${newCveCount} CVEs, ${newEventCount} events, ${newActorCount} actors`;

  logger.info('Step 6/6: Logging update results');

  try {
    db.insert(updateLogs)
      .values({
        timestamp: new Date().toISOString(),
        success,
        source: 'scheduler',
        summary,
        newCVEs: newCveCount,
        newEvents: newEventCount,
        newActors: newActorCount,
        durationMs,
        rawResponse: aiIntel ? JSON.stringify(aiIntel).slice(0, 10000) : null,
        error: errors.length > 0 ? errors.join('; ') : null,
      })
      .run();
    saveDatabase();
  } catch (error) {
    logger.error(
      { error: error instanceof Error ? error.message : String(error) },
      'Failed to log update results',
    );
  }

  const result: UpdateResult = {
    success,
    summary,
    newCVEs: newCveCount,
    newEvents: newEventCount,
    newActors: newActorCount,
    durationMs,
    errors,
  };

  logger.info(result, '=== Update pipeline complete ===');
  return result;
}

// ── Retry wrapper ───────────────────────────────────────────────

async function runUpdateWithRetry(maxRetries = 3, retryDelayMs = 3600000): Promise<UpdateResult> {
  for (let attempt = 1; attempt <= maxRetries; attempt++) {
    try {
      logger.info({ attempt, maxRetries }, 'Running update attempt');
      const result = await runUpdate();

      if (result.success || attempt === maxRetries) {
        return result;
      }

      // If there were errors but not a complete failure, still retry
      if (result.errors.length > 0 && attempt < maxRetries) {
        logger.warn(
          { attempt, errors: result.errors, retryDelayMs },
          'Update had errors, scheduling retry',
        );
        await sleep(retryDelayMs);
      }
    } catch (error) {
      logger.error(
        {
          attempt,
          maxRetries,
          error: error instanceof Error ? error.message : String(error),
        },
        'Update attempt failed with exception',
      );

      if (attempt < maxRetries) {
        logger.info({ retryDelayMs }, 'Waiting before retry');
        await sleep(retryDelayMs);
      } else {
        return {
          success: false,
          summary: `All ${maxRetries} update attempts failed`,
          newCVEs: 0,
          newEvents: 0,
          newActors: 0,
          durationMs: 0,
          errors: [error instanceof Error ? error.message : String(error)],
        };
      }
    }
  }

  // Should never reach here, but TypeScript needs it
  return {
    success: false,
    summary: 'Update failed unexpectedly',
    newCVEs: 0,
    newEvents: 0,
    newActors: 0,
    durationMs: 0,
    errors: ['Unexpected exit from retry loop'],
  };
}

// ── Scheduler setup ─────────────────────────────────────────────

export function setupScheduler(): void {
  const cronExpression = process.env.UPDATE_CRON || '0 6 * * *';

  if (!cron.validate(cronExpression)) {
    logger.error(
      { cronExpression },
      'Invalid cron expression, falling back to default',
    );
    return setupSchedulerWithCron('0 6 * * *');
  }

  setupSchedulerWithCron(cronExpression);
}

function setupSchedulerWithCron(cronExpression: string): void {
  logger.info(
    { cronExpression },
    'Scheduling threat intelligence updates',
  );

  cron.schedule(cronExpression, async () => {
    logger.info('Scheduled update triggered');
    try {
      await runUpdateWithRetry(3, 3600000);
    } catch (error) {
      logger.error(
        { error: error instanceof Error ? error.message : String(error) },
        'Scheduled update failed completely',
      );
    }
  });

  logger.info('Scheduler initialized successfully');
}
