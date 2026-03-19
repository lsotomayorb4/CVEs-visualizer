import { Hono } from 'hono';
import { getDb } from '../db/client.js';
import { cves } from '../db/schema.js';
import { eq, desc, asc, like, or, and, sql, count } from 'drizzle-orm';

const app = new Hono();

// GET / - List CVEs with filtering, searching, sorting, and pagination
app.get('/', (c) => {
  const db = getDb();
  try {
    const severity = c.req.query('severity');
    const exploitedInWild = c.req.query('exploitedInWild');
    const search = c.req.query('search');
    const sort = c.req.query('sort') || 'datePublished';
    const order = c.req.query('order') || 'desc';
    const page = parseInt(c.req.query('page') || '1', 10);
    const pageSize = parseInt(c.req.query('pageSize') || '50', 10);

    const conditions: ReturnType<typeof eq>[] = [];

    if (severity) {
      conditions.push(eq(cves.severity, severity));
    }

    if (exploitedInWild !== undefined && exploitedInWild !== null && exploitedInWild !== '') {
      const boolVal = exploitedInWild === 'true' || exploitedInWild === '1';
      conditions.push(eq(cves.exploitedInWild, boolVal));
    }

    if (search) {
      const searchPattern = `%${search}%`;
      conditions.push(
        or(
          like(cves.id, searchPattern),
          like(cves.product, searchPattern),
          like(cves.vendor, searchPattern),
          like(cves.description, searchPattern),
        )!,
      );
    }

    const whereClause = conditions.length > 0 ? and(...conditions) : undefined;

    // Determine sort column
    let sortColumn;
    switch (sort) {
      case 'cvss':
        sortColumn = cves.cvss;
        break;
      case 'severity':
        sortColumn = cves.severity;
        break;
      case 'datePublished':
      default:
        sortColumn = cves.datePublished;
        break;
    }

    const orderFn = order === 'asc' ? asc : desc;

    // Get total count
    const [totalResult] = db
      .select({ count: count() })
      .from(cves)
      .where(whereClause)
      .all();

    const total = totalResult.count;
    const offset = (page - 1) * pageSize;

    // Get paginated results
    const results = db
      .select()
      .from(cves)
      .where(whereClause)
      .orderBy(orderFn(sortColumn))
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
    return c.json({ error: 'Failed to fetch CVEs', detail: message }, 500);
  }
});

// GET /prioritized - CVEs ordered by risk score for PACO integration
app.get('/prioritized', (c) => {
  const db = getDb();
  try {
    const results = db
      .select({
        id: cves.id,
        cvss: cves.cvss,
        severity: cves.severity,
        product: cves.product,
        vendor: cves.vendor,
        description: cves.description,
        exploitedInWild: cves.exploitedInWild,
        patchAvailable: cves.patchAvailable,
        datePublished: cves.datePublished,
        dateAdded: cves.dateAdded,
        attackVector: cves.attackVector,
        cweId: cves.cweId,
        references: cves.references,
        source: cves.source,
        riskScore: sql<number>`${cves.cvss} * CASE WHEN ${cves.exploitedInWild} = 1 THEN 2 ELSE 1 END`.as('risk_score'),
      })
      .from(cves)
      .orderBy(desc(sql`${cves.cvss} * CASE WHEN ${cves.exploitedInWild} = 1 THEN 2 ELSE 1 END`))
      .all();

    return c.json({ data: results });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return c.json({ error: 'Failed to fetch prioritized CVEs', detail: message }, 500);
  }
});

// GET /:id - Get single CVE by ID
app.get('/:id', (c) => {
  const db = getDb();
  try {
    const id = c.req.param('id');
    const result = db
      .select()
      .from(cves)
      .where(eq(cves.id, id))
      .all();

    if (result.length === 0) {
      return c.json({ error: 'CVE not found' }, 404);
    }

    return c.json({ data: result[0] });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return c.json({ error: 'Failed to fetch CVE', detail: message }, 500);
  }
});

export default app;
