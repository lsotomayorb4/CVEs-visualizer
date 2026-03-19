import { sqliteTable, text, integer, real } from 'drizzle-orm/sqlite-core';

export const cves = sqliteTable('cves', {
  id: text('id').primaryKey(),
  cvss: real('cvss').notNull(),
  severity: text('severity').notNull(),
  product: text('product').notNull(),
  vendor: text('vendor').notNull(),
  description: text('description').notNull(),
  exploitedInWild: integer('exploited_in_wild', { mode: 'boolean' }).notNull().default(false),
  patchAvailable: integer('patch_available', { mode: 'boolean' }).notNull().default(false),
  datePublished: text('date_published').notNull(),
  dateAdded: text('date_added').notNull(),
  attackVector: text('attack_vector').notNull().default('Network'),
  cweId: text('cwe_id'),
  references: text('references', { mode: 'json' }).$type<string[]>().notNull().default([]),
  source: text('source').notNull().default('nvd'),
});

export const threatActors = sqliteTable('threat_actors', {
  id: text('id').primaryKey(),
  label: text('label').notNull(),
  origin: text('origin').notNull(),
  lat: real('lat').notNull(),
  lng: real('lng').notNull(),
  color: text('color').notNull().default('#ef4444'),
  ttps: text('ttps', { mode: 'json' }).$type<string[]>().notNull().default([]),
  description: text('description').notNull(),
  active: integer('active', { mode: 'boolean' }).notNull().default(true),
  lastSeen: text('last_seen').notNull(),
  source: text('source').notNull(),
  dateAdded: text('date_added').notNull(),
});

export const geoEvents = sqliteTable('geo_events', {
  id: text('id').primaryKey(),
  lat: real('lat').notNull(),
  lng: real('lng').notNull(),
  label: text('label').notNull(),
  severity: text('severity').notNull(),
  detail: text('detail').notNull(),
  date: text('date').notNull(),
  category: text('category').notNull(),
  actors: text('actors', { mode: 'json' }).$type<string[]>().notNull().default([]),
  cves: text('cves', { mode: 'json' }).$type<string[]>().notNull().default([]),
  source: text('source').notNull(),
  dateAdded: text('date_added').notNull(),
});

export const graphLinks = sqliteTable('graph_links', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  sourceId: text('source_id').notNull(),
  targetId: text('target_id').notNull(),
  label: text('label').notNull(),
  type: text('type').notNull(),
  confidence: real('confidence').notNull().default(0.8),
  dateAdded: text('date_added').notNull(),
  source: text('source').notNull(),
});

export const campaigns = sqliteTable('campaigns', {
  id: text('id').primaryKey(),
  name: text('name').notNull(),
  actors: text('actors', { mode: 'json' }).$type<string[]>().notNull().default([]),
  targets: text('targets', { mode: 'json' }).$type<string[]>().notNull().default([]),
  cves: text('cves', { mode: 'json' }).$type<string[]>().notNull().default([]),
  techniques: text('techniques', { mode: 'json' }).$type<string[]>().notNull().default([]),
  description: text('description').notNull(),
  startDate: text('start_date').notNull(),
  severity: text('severity').notNull(),
  active: integer('active', { mode: 'boolean' }).notNull().default(true),
  source: text('source').notNull(),
  dateAdded: text('date_added').notNull(),
});

export const timelineEvents = sqliteTable('timeline_events', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  date: text('date').notNull(),
  title: text('title').notNull(),
  description: text('description').notNull(),
  severity: text('severity').notNull(),
  category: text('category').notNull(),
  relatedCVEs: text('related_cves', { mode: 'json' }).$type<string[]>().notNull().default([]),
  relatedActors: text('related_actors', { mode: 'json' }).$type<string[]>().notNull().default([]),
  source: text('source').notNull(),
  dateAdded: text('date_added').notNull(),
});

export const updateLogs = sqliteTable('update_logs', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  timestamp: text('timestamp').notNull(),
  success: integer('success', { mode: 'boolean' }).notNull(),
  source: text('source').notNull(),
  summary: text('summary').notNull(),
  newCVEs: integer('new_cves').notNull().default(0),
  newEvents: integer('new_events').notNull().default(0),
  newActors: integer('new_actors').notNull().default(0),
  durationMs: integer('duration_ms').notNull().default(0),
  rawResponse: text('raw_response'),
  error: text('error'),
});
