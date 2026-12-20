import { createArtifactStoreFromConfig, createLogger, loadConfig } from '@vigil/core';
import { loadM1RuleSet } from '@vigil/m1-email-domain';
import { createJobQueue } from './queue';
import { EmailService } from './services/email';
import { createAuditRunner } from './services/runner';
import { createAuditStore } from './store';

async function main(): Promise<void> {
  const config = loadConfig();
  if (config.queueDriver !== 'bullmq') {
    throw new Error('The standalone worker requires QUEUE_DRIVER=bullmq (or REDIS_URL). For local dev, run the API with the in-process memory queue.');
  }
  const logger = createLogger({ service: 'vigilforwhat-worker', level: config.logLevel, base: { component: 'worker' } });
  const store = await createAuditStore(config);
  const artifactStore = createArtifactStoreFromConfig(config);
  const queue = createJobQueue(config, logger);
  const ruleSet = loadM1RuleSet();
  const emailService = new EmailService({ store, config, logger: logger.child({ component: 'email' }) });
  const runner = createAuditRunner({ store, artifactStore, config, ruleSet, notifier: emailService, logger });
  queue.process((auditId) => runner.run(auditId));

  logger.info(
    { queueDriver: config.queueDriver, storeDriver: config.storeDriver, artifactDriver: config.artifactDriver, moduleId: 'M1', ruleVersion: ruleSet.ruleVersion },
    'VigilForWhat worker started',
  );

  let closing = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (closing) return;
    closing = true;
    logger.info({ signal }, 'worker shutting down');
    try {
      await queue.close();
      await store.close();
      process.exit(0);
    } catch (error) {
      logger.error({ errorName: error instanceof Error ? error.name : 'Error' }, 'worker shutdown error');
      process.exit(1);
    }
  };
  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
}

main().catch((error: unknown) => {
  const record = {
    level: 'error',
    service: 'vigilforwhat-worker',
    msg: 'worker startup failed',
    errorName: error instanceof Error ? error.name : 'Error',
    detail: error instanceof Error ? error.message : String(error),
  };
  process.stderr.write(`${JSON.stringify(record)}\n`);
  process.exit(1);
});
