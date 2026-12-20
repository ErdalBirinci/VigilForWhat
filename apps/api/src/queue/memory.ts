import type { JobHandler, JobQueue } from './types';

/** In-process FIFO queue for local development and tests. Jobs run one at a time. */
export class MemoryJobQueue implements JobQueue {
  private readonly items: string[] = [];
  private handler?: JobHandler;
  private running = false;
  private closed = false;
  private drainScheduled = false;
  private readonly idleWaiters: Array<() => void> = [];

  constructor(private readonly onError?: (error: unknown, auditId: string) => void) {}

  enqueue(auditId: string): Promise<void> {
    if (this.closed) return Promise.reject(new Error('Queue is closed'));
    this.items.push(auditId);
    this.schedule();
    return Promise.resolve();
  }

  process(handler: JobHandler): void {
    this.handler = handler;
    this.schedule();
  }

  private schedule(): void {
    if (this.drainScheduled || this.closed) return;
    this.drainScheduled = true;
    queueMicrotask(() => {
      this.drainScheduled = false;
      void this.drain();
    });
  }

  private async drain(): Promise<void> {
    if (this.running || this.closed) {
      if (this.items.length === 0) this.notifyIdle();
      return;
    }
    this.running = true;
    try {
      while (!this.closed && this.items.length > 0 && this.handler) {
        const auditId = this.items.shift()!;
        try {
          await this.handler(auditId);
        } catch (error) {
          this.onError?.(error, auditId);
        }
      }
    } finally {
      this.running = false;
      if (this.items.length > 0 && this.handler && !this.closed) this.schedule();
      else if (this.items.length === 0) this.notifyIdle();
    }
  }

  private notifyIdle(): void {
    const waiters = this.idleWaiters.splice(0);
    for (const resolve of waiters) resolve();
  }

  /** Resolves when no queued or running job remains. Intended for tests. */
  waitForIdle(): Promise<void> {
    if (!this.running && this.items.length === 0) return Promise.resolve();
    return new Promise((resolve) => this.idleWaiters.push(resolve));
  }

  async close(): Promise<void> {
    this.closed = true;
    this.notifyIdle();
  }
}
