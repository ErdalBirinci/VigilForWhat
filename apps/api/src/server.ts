import { createArtifactStoreFromConfig, createLogger, loadConfig } from '@vigil/core';
import { loadLegalSource } from '@vigil/legal';
import { loadM1RuleSet } from '@vigil/m1-email-domain';
import { buildApp } from './app';
import { createJobQueue } from './queue';
import { EmailService } from './services/email';
import { createAuditRunner } from './services/runner';
import { createStripeGateway } from './services/stripe-gateway';
import { createAuditStore } from './store';

async function main(): Promise<void> {
  const config = loadConfig();
  const logger = createLogger({ service: 'vigilforwhat-api', level: config.logLevel });
  const store = await createAuditStore(config);
  const artifactStore = createArtifactStoreFromConfig(config);
  const queue = createJobQueue(config, logger);
  const ruleSet = loadM1RuleSet();
  const legalSource = loadLegalSource();
  const emailService = new EmailService({ store, config, logger: logger.child({ component: 'email' }) });
  const stripeGateway = createStripeGateway(config);

  const app = await buildApp({ config, store, artifactStore, queue, ruleSet, legalSource, emailService, stripeGateway, logger });

  if (config.queueDriver === 'memory') {
    // Local dev and single-process mode: run the audit worker inside the API process.
    const runner = createAuditRunner({
      store,
      artifactStore,
      config,
      ruleSet,
      notifier: emailService,
      logger: logger.child({ component: 'worker' }),
    });
    queue.process((auditId) => runner.run(auditId));
  } else {
    logger.info({ queueDriver: config.queueDriver }, 'BullMQ mode: audits are processed by the separate worker service');
  }

  await app.listen({ host: config.host, port: config.port });
  logger.info(
    {
      host: config.host,
      port: config.port,
      nodeEnv: config.nodeEnv,
      storeDriver: config.storeDriver,
      queueDriver: config.queueDriver,
      artifactDriver: config.artifactDriver,
      billingConfigured: stripeGateway.configured,
      captchaProvider: config.captcha.provider,
      emailProvider: config.email.resendApiKey ? 'resend' : config.nodeEnv === 'production' ? 'disabled' : 'memory',
      ruleVersion: ruleSet.ruleVersion,
    },
    'VigilForWhat API listening',
  );

  let closing = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (closing) return;
    closing = true;
    logger.info({ signal }, 'shutting down');
    try {
      await app.close();
      process.exit(0);
    } catch (error) {
      logger.error({ errorName: error instanceof Error ? error.name : 'Error' }, 'error during shutdown');
      process.exit(1);
    }
  };
  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
}

main().catch((error: unknown) => {
  const record = {
    level: 'error',
    service: 'vigilforwhat-api',
    msg: 'startup failed',
    errorName: error instanceof Error ? error.name : 'Error',
    detail: error instanceof Error ? error.message : String(error),
  };
  process.stderr.write(`${JSON.stringify(record)}\n`);
  process.exit(1);
});
