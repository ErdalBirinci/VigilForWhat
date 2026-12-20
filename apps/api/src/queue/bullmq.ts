import { Queue, Worker } from 'bullmq';
import IORedis from 'ioredis';
import type { Logger } from '@vigil/core';
import type { JobHandler, JobQueue } from './types';

export const AUDIT_QUEUE_NAME = 'vigil-audits';

export class BullJobQueue implements JobQueue {
  private readonly redisUrl: string;
  private readonly connection: IORedis;
  private readonly queue: Queue;
  private worker?: Worker;
  private workerConnection?: IORedis;
  private readonly logger?: Logger;

  constructor(redisUrl: string, logger?: Logger) {
    this.redisUrl = redisUrl;
    this.logger = logger?.child({ component: 'queue' });
    this.connection = new IORedis(redisUrl, { maxRetriesPerRequest: null });
    this.connection.on('error', (error) => this.logger?.error({ errorName: error.name }, 'Redis queue connection error'));
    this.queue = new Queue(AUDIT_QUEUE_NAME, {
      connection: this.connection,
      defaultJobOptions: {
        attempts: 1,
        removeOnComplete: 1000,
        removeOnFail: 1000,
      },
    });
    this.queue.on('error', (error) => this.logger?.error({ errorName: error.name }, 'Audit queue error'));
  }

  async enqueue(auditId: string): Promise<void> {
    await this.queue.add('audit', { auditId }, { jobId: auditId });
  }

  process(handler: JobHandler): void {
    this.workerConnection = new IORedis(this.redisUrl, { maxRetriesPerRequest: null });
    this.worker = new Worker(
      AUDIT_QUEUE_NAME,
      async (job) => {
        const auditId = (job.data as { auditId?: unknown } | undefined)?.auditId;
        if (typeof auditId !== 'string' || !auditId) throw new Error('Invalid audit job payload');
        await handler(auditId);
      },
      { connection: this.workerConnection, concurrency: 2 },
    );
    this.worker.on('failed', (job, error) => {
      this.logger?.error({ jobId: job?.id, errorName: error.name }, 'Audit worker job failed');
    });
    this.worker.on('error', (error) => this.logger?.error({ errorName: error.name }, 'Audit worker error'));
  }

  async close(): Promise<void> {
    await this.worker?.close().catch(() => undefined);
    await this.queue.close().catch(() => undefined);
    this.workerConnection?.disconnect();
    this.connection.disconnect();
  }
}
