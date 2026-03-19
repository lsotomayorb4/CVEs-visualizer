import { db } from '../server/src/db/client.js';
import { updateLogs } from '../server/src/db/schema.js';
import { desc } from 'drizzle-orm';

const latest = db.select().from(updateLogs).orderBy(desc(updateLogs.timestamp)).limit(1).all();

if (latest.length === 0) {
  console.log('No updates found. Run `pnpm db:seed` first, then `pnpm update:run`.');
} else {
  const log = latest[0];
  console.log(`Last Update: ${log.timestamp}`);
  console.log(`Success: ${log.success ? '✓' : '✗'}`);
  console.log(`Source: ${log.source}`);
  console.log(`Summary: ${log.summary}`);
  console.log(`New CVEs: ${log.newCVEs} | Events: ${log.newEvents} | Actors: ${log.newActors}`);
  console.log(`Duration: ${log.durationMs}ms`);
  if (log.error) console.log(`Error: ${log.error}`);
}
