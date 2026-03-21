import { nvdLimiter } from '../utils/rate-limiter.js';
import { logger } from '../utils/logger.js';
import type { CVE, Severity, AttackVector } from 'shared';

// ── NVD API v2 response types ──────────────────────────────────
interface NvdCvssData {
  version: string;
  baseScore: number;
  attackVector?: string;
}

interface NvdCvssMetric {
  cvssData: NvdCvssData;
}

interface NvdWeaknessDescription {
  lang: string;
  value: string;
}

interface NvdWeakness {
  description: NvdWeaknessDescription[];
}

interface NvdDescription {
  lang: string;
  value: string;
}

interface NvdReference {
  url: string;
  source?: string;
  tags?: string[];
}

interface NvdCveItem {
  id: string;
  descriptions: NvdDescription[];
  metrics?: {
    cvssMetricV31?: NvdCvssMetric[];
    cvssMetricV30?: NvdCvssMetric[];
    cvssMetricV2?: Array<{
      cvssData: { baseScore: number };
    }>;
  };
  weaknesses?: NvdWeakness[];
  references?: NvdReference[];
  published: string;
  configurations?: unknown[];
}

interface NvdResponse {
  resultsPerPage: number;
  startIndex: number;
  totalResults: number;
  vulnerabilities: Array<{ cve: NvdCveItem }>;
}

// ── Helpers ─────────────────────────────────────────────────────

function cvssToSeverity(cvss: number): Severity {
  if (cvss >= 9.0) return 'CRITICAL';
  if (cvss >= 7.0) return 'HIGH';
  if (cvss >= 4.0) return 'MEDIUM';
  return 'LOW';
}

function mapAttackVector(raw?: string): AttackVector {
  switch (raw?.toUpperCase()) {
    case 'NETWORK':
      return 'Network';
    case 'ADJACENT_NETWORK':
    case 'ADJACENT':
      return 'Adjacent';
    case 'LOCAL':
      return 'Local';
    case 'PHYSICAL':
      return 'Physical';
    default:
      return 'Network';
  }
}

function extractDescription(descriptions: NvdDescription[]): string {
  const en = descriptions.find((d) => d.lang === 'en');
  return en?.value ?? descriptions[0]?.value ?? 'No description available';
}

function extractCvssV31(metrics?: NvdCveItem['metrics']): {
  score: number;
  vector: AttackVector;
} {
  const v31 = metrics?.cvssMetricV31?.[0];
  if (v31) {
    return {
      score: v31.cvssData.baseScore,
      vector: mapAttackVector(v31.cvssData.attackVector),
    };
  }
  const v30 = metrics?.cvssMetricV30?.[0];
  if (v30) {
    return {
      score: v30.cvssData.baseScore,
      vector: mapAttackVector(v30.cvssData.attackVector),
    };
  }
  const v2 = metrics?.cvssMetricV2?.[0];
  if (v2) {
    return { score: v2.cvssData.baseScore, vector: 'Network' };
  }
  return { score: 0, vector: 'Network' };
}

function extractCwe(weaknesses?: NvdWeakness[]): string | null {
  if (!weaknesses || weaknesses.length === 0) return null;
  const desc = weaknesses[0].description;
  if (!desc || desc.length === 0) return null;
  const value = desc[0].value;
  return value && value !== 'NVD-CWE-noinfo' && value !== 'NVD-CWE-Other'
    ? value
    : null;
}

function extractReferences(refs?: NvdReference[]): string[] {
  if (!refs) return [];
  return refs.map((r) => r.url);
}

function extractVendorProduct(cve: NvdCveItem): { vendor: string; product: string } {
  // Try CPE data from configurations first (most accurate)
  if (cve.configurations) {
    for (const config of cve.configurations as any[]) {
      const nodes = config?.nodes ?? [];
      for (const node of nodes) {
        const cpeMatches = node?.cpeMatch ?? [];
        for (const match of cpeMatches) {
          const cpe = match?.criteria as string | undefined;
          if (cpe) {
            // CPE format: cpe:2.3:a:vendor:product:version:...
            const parts = cpe.split(':');
            if (parts.length >= 5) {
              const vendor = parts[3] ?? 'Unknown';
              const product = parts[4] ?? 'Unknown';
              if (vendor !== '*' && vendor !== '-') {
                return {
                  vendor: vendor.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase()),
                  product: product.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase()),
                };
              }
            }
          }
        }
      }
    }
  }

  // Fallback: extract from description heuristically
  const desc = extractDescription(cve.descriptions);
  const firstSentence = desc.split(/[.!]/)[ 0] ?? '';

  // Look for patterns like "Product Name before/through version"
  const beforeMatch = firstSentence.match(/^([A-Z][\w\s.+-]+?)\s+(?:before|through|prior to|up to|versions?\s)/i);
  if (beforeMatch) {
    const name = beforeMatch[1].trim();
    const parts = name.split(/\s+/);
    return {
      vendor: parts[0] ?? 'Unknown',
      product: name,
    };
  }

  // Look for "in Product" pattern
  const inMatch = firstSentence.match(/(?:vulnerability|issue|flaw|bug)\s+in\s+([A-Z][\w\s.+-]+?)(?:\s+(?:allows|enables|permits|could|may|before|through|version))/i);
  if (inMatch) {
    const name = inMatch[1].trim();
    const parts = name.split(/\s+/);
    return {
      vendor: parts[0] ?? 'Unknown',
      product: name,
    };
  }

  // Simple: take first capitalized word(s) that aren't articles
  const words = firstSentence.split(/\s+/).filter(w => !['A', 'An', 'The', 'In', 'On', 'For'].includes(w));
  const vendor = words[0] ?? 'Unknown';
  const product = words.slice(0, 2).join(' ') || 'Unknown';
  return { vendor, product };
}

// ── Main fetch function ─────────────────────────────────────────

export interface NvdFetchOptions {
  pubStartDate?: string; // ISO date string
  pubEndDate?: string; // ISO date string
  resultsPerPage?: number;
}

export async function fetchNvdCves(options: NvdFetchOptions = {}): Promise<CVE[]> {
  const {
    pubStartDate,
    pubEndDate,
    resultsPerPage = 100,
  } = options;

  const baseUrl = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
  const apiKey = process.env.NVD_API_KEY;
  const allCves: CVE[] = [];
  let startIndex = 0;
  let totalResults = Infinity;

  logger.info(
    { pubStartDate, pubEndDate },
    'Starting NVD CVE fetch',
  );

  while (startIndex < totalResults) {
    const url = new URL(baseUrl);
    url.searchParams.set('startIndex', String(startIndex));
    url.searchParams.set('resultsPerPage', String(resultsPerPage));

    if (pubStartDate) url.searchParams.set('pubStartDate', pubStartDate);
    if (pubEndDate) url.searchParams.set('pubEndDate', pubEndDate);

    const headers: Record<string, string> = {
      'Accept': 'application/json',
    };
    if (apiKey) {
      headers['apiKey'] = apiKey;
    }

    const data = await nvdLimiter.run(async () => {
      logger.debug({ startIndex, url: url.toString() }, 'Fetching NVD page');

      const response = await fetch(url.toString(), { headers });

      if (!response.ok) {
        const body = await response.text().catch(() => '');
        throw new Error(
          `NVD API error ${response.status}: ${response.statusText} – ${body}`,
        );
      }

      return (await response.json()) as NvdResponse;
    });

    totalResults = data.totalResults;

    logger.info(
      {
        startIndex,
        fetched: data.vulnerabilities.length,
        totalResults,
      },
      'NVD page fetched',
    );

    for (const item of data.vulnerabilities) {
      const cve = item.cve;
      const { score, vector } = extractCvssV31(cve.metrics);
      const { vendor, product } = extractVendorProduct(cve);

      allCves.push({
        id: cve.id,
        cvss: score,
        severity: cvssToSeverity(score),
        product,
        vendor,
        description: extractDescription(cve.descriptions),
        exploitedInWild: false, // Will be enriched by CISA KEV
        patchAvailable: false,
        datePublished: cve.published,
        dateAdded: new Date().toISOString(),
        attackVector: vector,
        cweId: extractCwe(cve.weaknesses),
        references: extractReferences(cve.references),
        source: 'nvd',
      });
    }

    startIndex += data.resultsPerPage;

    // If we got fewer results than requested, we are done
    if (data.vulnerabilities.length < resultsPerPage) {
      break;
    }
  }

  logger.info({ total: allCves.length }, 'NVD fetch complete');
  return allCves;
}
