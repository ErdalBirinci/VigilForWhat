import { join } from 'node:path';
import type { AppConfig } from '@vigil/core';
import { createDatabase, runMigrations } from '../db/client';
import { MemoryAuditStore } from './memory';
import { PostgresAuditStore } from './postgres';
import type { AuditStore } from './types';

export type { AuditStore } from './types';
export { MemoryAuditStore } from './memory';
export { PostgresAuditStore } from './postgres';

export async function createAuditStore(config: AppConfig): Promise<AuditStore> {
  if (config.storeDriver === 'memory') return new MemoryAuditStore();
  if (config.storeDriver === 'json') return new MemoryAuditStore(join(config.dataDir, 'store.json'));
  if (!config.databaseUrl) throw new Error('DATABASE_URL is required for the PostgreSQL store');
  const { db, pool } = createDatabase(config.databaseUrl);
  try {
    if (process.env.AUTO_MIGRATE !== 'false') await runMigrations(db);
  } catch (error) {
    await pool.end().catch(() => undefined);
    throw error;
  }
  return new PostgresAuditStore(db, pool);
}
