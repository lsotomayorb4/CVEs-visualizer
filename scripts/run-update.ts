import { runUpdate } from '../server/src/ingestion/scheduler.js';
import { logger } from '../server/src/utils/logger.js';

async function main() {
  logger.info('Manual update triggered via script');
  const result = await runUpdate();
  logger.info({ result }, 'Update completed');
  process.exit(result.success ? 0 : 1);
}

main().catch((err) => {
  logger.error(err, 'Update script failed');
  process.exit(1);
});
