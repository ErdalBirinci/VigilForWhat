import type { AppConfig, Logger } from '@vigil/core';
import { BullJobQueue } from './bullmq';
import { MemoryJobQueue } from './memory';
import type { JobQueue } from './types';

export type { JobHandler, JobQueue } from './types';
export { MemoryJobQueue } from './memory';
export { BullJobQueue, AUDIT_QUEUE_NAME } from './bullmq';

export function createJobQueue(config: AppConfig, logger?: Logger): JobQueue {
  if (config.queueDriver === 'bullmq') {
    if (!config.redisUrl) throw new Error('REDIS_URL is required for the BullMQ queue');
    return new BullJobQueue(config.redisUrl, logger);
  }
  return new MemoryJobQueue((error, auditId) => {
    logger?.error({ auditId, errorName: error instanceof Error ? error.name : 'Error' }, 'In-memory audit job failed');
  });
}
