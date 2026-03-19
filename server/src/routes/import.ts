import { Hono } from 'hono';
import { getDb, saveDatabase } from '../db/client.js';
import { cves } from '../db/schema.js';
import { logger } from '../utils/logger.js';
import { nvdLimiter } from '../utils/rate-limiter.js';
import type { CVE, Severity, AttackVector } from 'shared';

const app = new Hono();

// NVD API v2 types (inlined to keep self-contained)
interface NvdCveItem {
  id: string;
  descriptions: Array<{ lang: string; value: string }>;
  metrics?: {
    cvssMetricV31?: Array<{ cvssData: { baseScore: number; attackVector?: string } }>;
    cvssMetricV30?: Array<{ cvssData: { baseScore: number; attackVector?: string } }>;
    cvssMetricV2?: Array<{ cvssData: { baseScore: number } }>;
  };
  weaknesses?: Array<{ description: Array<{ lang: string; value: string }> }>;
  references?: Array<{ url: string }>;
  published: string;
}

interface NvdResponse {
  resultsPerPage: number;
  startIndex: number;
  totalResults: number;
  vulnerabilities: Array<{ cve: NvdCveItem }>;
}

function cvssToSeverity(cvss: number): Severity {
  if (cvss >= 9.0) return 'CRITICAL';
  if (cvss >= 7.0) return 'HIGH';
  if (cvss >= 4.0) return 'MEDIUM';
  return 'LOW';
}

function mapAttackVector(raw?: string): AttackVector {
  switch (raw?.toUpperCase()) {
    case 'NETWORK': return 'Network';
    case 'ADJACENT_NETWORK': case 'ADJACENT': return 'Adjacent';
    case 'LOCAL': return 'Local';
    case 'PHYSICAL': return 'Physical';
    default: return 'Network';
  }
}

// POST /import - Import CVEs from NVD with filters
// Body: { startDate, endDate, keyword?, vendor?, minCvss?, severity?, maxResults? }
app.post('/', async (c) => {
  const db = getDb();
  const body = await c.req.json().catch(() => ({}));

  const {
    startDate,
    endDate,
    keyword,
    vendor,
    minCvss,
    severity,
    maxResults = 500,
  } = body as {
    startDate?: string;
    endDate?: string;
    keyword?: string;
    vendor?: string;
    minCvss?: number;
    severity?: string;
    maxResults?: number;
  };

  if (!startDate || !endDate) {
    return c.json({ error: 'startDate and endDate are required (ISO format)' }, 400);
  }

  logger.info({ startDate, endDate, keyword, vendor, minCvss, severity }, 'Starting CVE import');

  try {
    const baseUrl = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
    const apiKey = process.env.NVD_API_KEY;
    const allCves: CVE[] = [];
    let startIndex = 0;
    let totalResults = Infinity;
    const resultsPerPage = 100;

    while (startIndex < totalResults && allCves.length < maxResults) {
      const url = new URL(baseUrl);
      url.searchParams.set('startIndex', String(startIndex));
      url.searchParams.set('resultsPerPage', String(resultsPerPage));
      url.searchParams.set('pubStartDate', new Date(startDate).toISOString());
      url.searchParams.set('pubEndDate', new Date(endDate).toISOString());

      if (keyword) url.searchParams.set('keywordSearch', keyword);

      const headers: Record<string, string> = { Accept: 'application/json' };
      if (apiKey) headers['apiKey'] = apiKey;

      const data = await nvdLimiter.run(async () => {
        const response = await fetch(url.toString(), { headers });
        if (!response.ok) {
          const text = await response.text().catch(() => '');
          throw new Error(`NVD API ${response.status}: ${text}`);
        }
        return (await response.json()) as NvdResponse;
      });

      totalResults = data.totalResults;

      for (const item of data.vulnerabilities) {
        const cveItem = item.cve;
        const v31 = cveItem.metrics?.cvssMetricV31?.[0];
        const v30 = cveItem.metrics?.cvssMetricV30?.[0];
        const v2 = cveItem.metrics?.cvssMetricV2?.[0];
        const score = v31?.cvssData.baseScore ?? v30?.cvssData.baseScore ?? v2?.cvssData.baseScore ?? 0;
        const attackVector = mapAttackVector(v31?.cvssData.attackVector ?? v30?.cvssData.attackVector);

        // Apply client-side filters
        if (minCvss && score < minCvss) continue;
        if (severity && cvssToSeverity(score) !== severity) continue;

        const desc = cveItem.descriptions.find((d) => d.lang === 'en')?.value ?? cveItem.descriptions[0]?.value ?? '';
        const vendorName = desc.split(/\s+/)[0] ?? 'Unknown';
        const productName = desc.split('.')[0]?.split(/\s+/).slice(0, 3).join(' ') ?? 'Unknown';

        if (vendor && !vendorName.toLowerCase().includes(vendor.toLowerCase()) && !desc.toLowerCase().includes(vendor.toLowerCase())) {
          continue;
        }

        const cweDesc = cveItem.weaknesses?.[0]?.description;
        const cweId = cweDesc?.[0]?.value;

        allCves.push({
          id: cveItem.id,
          cvss: score,
          severity: cvssToSeverity(score),
          product: productName,
          vendor: vendorName,
          description: desc,
          exploitedInWild: false,
          patchAvailable: false,
          datePublished: cveItem.published,
          dateAdded: new Date().toISOString(),
          attackVector,
          cweId: cweId && cweId !== 'NVD-CWE-noinfo' ? cweId : null,
          references: cveItem.references?.map((r) => r.url) ?? [],
          source: 'nvd',
        });

        if (allCves.length >= maxResults) break;
      }

      startIndex += resultsPerPage;
      if (data.vulnerabilities.length < resultsPerPage) break;
    }

    // Enrich with CISA KEV
    try {
      const kevRes = await fetch('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json');
      if (kevRes.ok) {
        const kevData = await kevRes.json() as { vulnerabilities: Array<{ cveID: string }> };
        const kevIds = new Set(kevData.vulnerabilities.map((v) => v.cveID));
        for (const cve of allCves) {
          if (kevIds.has(cve.id)) {
            cve.exploitedInWild = true;
          }
        }
        logger.info({ kevMatches: allCves.filter((c) => c.exploitedInWild).length }, 'CISA KEV enrichment applied');
      }
    } catch (e) {
      logger.warn('CISA KEV enrichment failed, continuing without it');
    }

    // Insert into DB with upsert
    let inserted = 0;
    for (const cve of allCves) {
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
              description: cve.description,
              exploitedInWild: cve.exploitedInWild,
              attackVector: cve.attackVector,
              cweId: cve.cweId,
              references: cve.references,
            },
          })
          .run();
        inserted++;
      } catch {}
    }

    saveDatabase();

    logger.info({ totalFetched: allCves.length, inserted }, 'CVE import complete');

    return c.json({
      success: true,
      totalAvailable: totalResults,
      fetched: allCves.length,
      inserted,
    });
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    logger.error({ error: msg }, 'CVE import failed');
    return c.json({ error: msg }, 500);
  }
});

export default app;
