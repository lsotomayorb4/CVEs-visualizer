import dotenv from 'dotenv';
import path from 'path';
import { fileURLToPath } from 'url';

// Load .env from project root before anything else
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const envPath = path.resolve(__dirname, '../../.env');
dotenv.config({ path: envPath });

import { serve } from '@hono/node-server';
import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { logger as honoLogger } from 'hono/logger';
import { logger } from './utils/logger.js';
import { initDatabase } from './db/client.js';
import { getHealthStatus } from './utils/health.js';
import { setupScheduler } from './ingestion/scheduler.js';
import cveRoutes from './routes/cves.js';
import actorRoutes from './routes/actors.js';
import graphRoutes from './routes/graph.js';
import timelineRoutes from './routes/timeline.js';
import campaignRoutes from './routes/campaigns.js';
import geoRoutes from './routes/geo.js';
import statsRoutes from './routes/stats.js';
import updateRoutes from './routes/update.js';
import searchRoutes from './routes/search.js';
import exportRoutes from './routes/export.js';
import importRoutes from './routes/import.js';
import analysisRoutes from './routes/analysis.js';
import fs from 'fs';

async function main() {
  // Initialize database first
  logger.info('Initializing database...');
  await initDatabase();
  logger.info('Database initialized');

  const app = new Hono();

  // Middleware
  app.use('*', cors());
  app.use('/api/*', honoLogger());

  // Health check
  app.get('/api/health', async (c) => {
    const health = await getHealthStatus();
    return c.json(health);
  });

  // API Routes
  app.route('/api/cves', cveRoutes);
  app.route('/api/actors', actorRoutes);
  app.route('/api/graph', graphRoutes);
  app.route('/api/timeline', timelineRoutes);
  app.route('/api/campaigns', campaignRoutes);
  app.route('/api/geo', geoRoutes);
  app.route('/api/stats', statsRoutes);
  app.route('/api/update', updateRoutes);
  app.route('/api/search', searchRoutes);
  app.route('/api/export', exportRoutes);
  app.route('/api/import', importRoutes);
  app.route('/api/analysis', analysisRoutes);

  // Serve static frontend in production
  const clientDist = path.resolve(process.cwd(), 'client', 'dist');
  if (fs.existsSync(clientDist)) {
    app.get('*', (c) => {
      const reqPath = new URL(c.req.url).pathname;
      const filePath = path.join(clientDist, reqPath);

      if (fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
        const ext = path.extname(filePath);
        const mimeTypes: Record<string, string> = {
          '.html': 'text/html',
          '.js': 'application/javascript',
          '.css': 'text/css',
          '.json': 'application/json',
          '.png': 'image/png',
          '.svg': 'image/svg+xml',
          '.ico': 'image/x-icon',
          '.woff2': 'font/woff2',
        };
        c.header('Content-Type', mimeTypes[ext] || 'application/octet-stream');
        return c.body(fs.readFileSync(filePath));
      }

      // SPA fallback
      return c.html(fs.readFileSync(path.join(clientDist, 'index.html'), 'utf-8'));
    });
  }

  const PORT = parseInt(process.env.PORT || '3001', 10);

  // Setup scheduler
  setupScheduler();

  logger.info(`Starting CTI Dashboard server on port ${PORT}`);

  serve({
    fetch: app.fetch,
    port: PORT,
  });

  logger.info(`CTI Dashboard running at http://localhost:${PORT}`);
  logger.info(`API available at http://localhost:${PORT}/api`);
}

main().catch((err) => {
  logger.error(err, 'Failed to start server');
  process.exit(1);
});
