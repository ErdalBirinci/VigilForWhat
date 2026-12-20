export type JobHandler = (auditId: string) => Promise<void>;

export interface JobQueue {
  enqueue(auditId: string): Promise<void>;
  /** Registers the job handler. In BullMQ mode this starts a worker in the current process. */
  process(handler: JobHandler): void;
  close(): Promise<void>;
}
