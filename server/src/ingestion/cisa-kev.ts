import { cisaLimiter } from '../utils/rate-limiter.js';
import { logger } from '../utils/logger.js';
import { getDb } from '../db/client.js';
import { cves } from '../db/schema.js';

// ── CISA KEV response types ────────────────────────────────────

interface CisaKevEntry {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  dueDate: string;
  knownRansomwareCampaignUse: string;
  shortDescription?: string;
  requiredAction?: string;
  notes?: string;
}

interface CisaKevResponse {
  title: string;
  catalogVersion: string;
  dateReleased: string;
  count: number;
  vulnerabilities: CisaKevEntry[];
}

export interface CisaKevResult {
  /** Set of all CVE IDs present in the KEV catalog */
  kevCveIds: Set<string>;
  /** KEV entries whose CVE IDs are NOT already in our database */
  newEntries: CisaKevEntry[];
  /** Total entries in the catalog */
  totalEntries: number;
}

const CISA_KEV_URL =
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

export async function fetchCisaKev(): Promise<CisaKevResult> {
  logger.info('Starting CISA KEV fetch');

  const data = await cisaLimiter.run(async () => {
    const response = await fetch(CISA_KEV_URL, {
      headers: { Accept: 'application/json' },
    });

    if (!response.ok) {
      const body = await response.text().catch(() => '');
      throw new Error(
        `CISA KEV API error ${response.status}: ${response.statusText} – ${body}`,
      );
    }

    return (await response.json()) as CisaKevResponse;
  });

  logger.info(
    { catalogVersion: data.catalogVersion, count: data.count },
    'CISA KEV catalog fetched',
  );

  // Build a Set of all KEV CVE IDs
  const kevCveIds = new Set<string>();
  for (const entry of data.vulnerabilities) {
    kevCveIds.add(entry.cveID);
  }

  // Determine which KEV entries are not already in our DB
  const db = getDb();
  const existingCves = db
    .select({ id: cves.id })
    .from(cves)
    .all();

  const existingIds = new Set(existingCves.map((row: { id: string }) => row.id));

  const newEntries = data.vulnerabilities.filter(
    (entry) => !existingIds.has(entry.cveID),
  );

  logger.info(
    { totalKev: kevCveIds.size, newEntries: newEntries.length },
    'CISA KEV processing complete',
  );

  return {
    kevCveIds,
    newEntries,
    totalEntries: data.count,
  };
}
