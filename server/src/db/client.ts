// @ts-ignore — sql.js has no type declarations
import initSqlJs, { type Database as SqlJsDatabase } from 'sql.js';
import { drizzle } from 'drizzle-orm/sql-js';
import type { SQLJsDatabase as DrizzleDb } from 'drizzle-orm/sql-js';
import * as schema from './schema.js';
import path from 'path';
import fs from 'fs';

const DB_PATH = process.env.DB_PATH || './data/threat-intel.db';

let sqlite: SqlJsDatabase | null = null;
let db: DrizzleDb<typeof schema> | null = null;

const CREATE_TABLES_SQL = `
  CREATE TABLE IF NOT EXISTS cves (
    id TEXT PRIMARY KEY,
    cvss REAL NOT NULL,
    severity TEXT NOT NULL,
    product TEXT NOT NULL,
    vendor TEXT NOT NULL,
    description TEXT NOT NULL,
    exploited_in_wild INTEGER NOT NULL DEFAULT 0,
    patch_available INTEGER NOT NULL DEFAULT 0,
    date_published TEXT NOT NULL,
    date_added TEXT NOT NULL,
    attack_vector TEXT NOT NULL DEFAULT 'Network',
    cwe_id TEXT,
    "references" TEXT NOT NULL DEFAULT '[]',
    source TEXT NOT NULL DEFAULT 'nvd'
  );

  CREATE TABLE IF NOT EXISTS threat_actors (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    origin TEXT NOT NULL,
    lat REAL NOT NULL,
    lng REAL NOT NULL,
    color TEXT NOT NULL DEFAULT '#ef4444',
    ttps TEXT NOT NULL DEFAULT '[]',
    description TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    last_seen TEXT NOT NULL,
    source TEXT NOT NULL,
    date_added TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS geo_events (
    id TEXT PRIMARY KEY,
    lat REAL NOT NULL,
    lng REAL NOT NULL,
    label TEXT NOT NULL,
    severity TEXT NOT NULL,
    detail TEXT NOT NULL,
    date TEXT NOT NULL,
    category TEXT NOT NULL,
    actors TEXT NOT NULL DEFAULT '[]',
    cves TEXT NOT NULL DEFAULT '[]',
    source TEXT NOT NULL,
    date_added TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS graph_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    label TEXT NOT NULL,
    type TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 0.8,
    date_added TEXT NOT NULL,
    source TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS campaigns (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    actors TEXT NOT NULL DEFAULT '[]',
    targets TEXT NOT NULL DEFAULT '[]',
    cves TEXT NOT NULL DEFAULT '[]',
    techniques TEXT NOT NULL DEFAULT '[]',
    description TEXT NOT NULL,
    start_date TEXT NOT NULL,
    severity TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    source TEXT NOT NULL,
    date_added TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS timeline_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    date TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    related_cves TEXT NOT NULL DEFAULT '[]',
    related_actors TEXT NOT NULL DEFAULT '[]',
    source TEXT NOT NULL,
    date_added TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS update_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    success INTEGER NOT NULL,
    source TEXT NOT NULL,
    summary TEXT NOT NULL,
    new_cves INTEGER NOT NULL DEFAULT 0,
    new_events INTEGER NOT NULL DEFAULT 0,
    new_actors INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    raw_response TEXT,
    error TEXT
  );

  CREATE INDEX IF NOT EXISTS idx_cves_severity ON cves(severity);
  CREATE INDEX IF NOT EXISTS idx_cves_exploited ON cves(exploited_in_wild);
  CREATE INDEX IF NOT EXISTS idx_cves_date ON cves(date_published);
  CREATE INDEX IF NOT EXISTS idx_geo_events_date ON geo_events(date);
  CREATE INDEX IF NOT EXISTS idx_graph_links_source ON graph_links(source_id);
  CREATE INDEX IF NOT EXISTS idx_graph_links_target ON graph_links(target_id);
  CREATE INDEX IF NOT EXISTS idx_timeline_date ON timeline_events(date);
`;

export async function initDatabase(): Promise<void> {
  const SQL = await initSqlJs();

  // Ensure data directory exists
  const dbDir = path.dirname(DB_PATH);
  if (!fs.existsSync(dbDir)) {
    fs.mkdirSync(dbDir, { recursive: true });
  }

  // Load existing database or create new
  if (fs.existsSync(DB_PATH)) {
    const buffer = fs.readFileSync(DB_PATH);
    sqlite = new SQL.Database(buffer);
  } else {
    sqlite = new SQL.Database();
  }

  // Enable foreign keys
  sqlite.run('PRAGMA foreign_keys = ON;');

  // Create tables
  sqlite.run(CREATE_TABLES_SQL);

  // Initialize Drizzle
  db = drizzle(sqlite, { schema });

  // Save to disk
  saveDatabase();
}

export function saveDatabase(): void {
  if (!sqlite) return;
  const dbDir = path.dirname(DB_PATH);
  if (!fs.existsSync(dbDir)) {
    fs.mkdirSync(dbDir, { recursive: true });
  }
  const data = sqlite.export();
  fs.writeFileSync(DB_PATH, Buffer.from(data));
}

export function getDb(): DrizzleDb<typeof schema> {
  if (!db) throw new Error('Database not initialized. Call initDatabase() first.');
  return db;
}

export function getSqlite(): SqlJsDatabase {
  if (!sqlite) throw new Error('Database not initialized. Call initDatabase() first.');
  return sqlite;
}

// Auto-save every 30 seconds
setInterval(() => {
  try { saveDatabase(); } catch {}
}, 30000);

// Save on process exit
process.on('exit', () => { try { saveDatabase(); } catch {} });
process.on('SIGINT', () => { saveDatabase(); process.exit(0); });
process.on('SIGTERM', () => { saveDatabase(); process.exit(0); });

// For backward compatibility — a lazy getter proxy
// This allows `import { db } from './client.js'` to work
// but will throw if used before initDatabase() is called
export { db };
