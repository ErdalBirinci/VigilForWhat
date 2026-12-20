import {
  createEvidenceRecorder,
  scoreFindings,
  silentLogger,
  verifyLedgerChain,
  type AppConfig,
  type ArtifactStore,
  type AuditModule,
  type AuditRecord,
  type Finding,
  type Logger,
  type RuleSet,
  type ScoringConfig,
} from '@vigil/core';
import {
  createM1Module,
  createRealM1Providers,
  loadM1RuleSet,
  loadM1ScoringConfig,
  validateFindingEvidence,
  type M1Context,
  type M1Providers,
} from '@vigil/m1-email-domain';
import { loadBasicHygieneRuleSet, runBasicHygiene } from './basic-hygiene';
import type { AuditStore } from '../store/types';

export interface AuditRunner {
  run(auditId: string): Promise<void>;
}

export interface AuditNotifier {
  auditCompleted(audit: AuditRecord): Promise<void>;
}

export interface AuditRunnerDeps {
  store: AuditStore;
  artifactStore: ArtifactStore;
  config: AppConfig;
  ruleSet?: RuleSet;
  scoringConfig?: ScoringConfig;
  module?: AuditModule<M1Context>;
  hygieneRuleSet?: RuleSet;
  createProviders?: (audit: { id: string; domain: string }) => M1Providers;
  notifier?: AuditNotifier;
  now?: () => Date;
  idGenerator?: () => string;
  logger?: Logger;
}

const TIMEOUT_MESSAGE = 'The audit job exceeded its time limit.';
const RULES_CHANGED_MESSAGE = 'The rule set changed after this audit was created. Start a new audit.';
const GENERIC_FAILURE_MESSAGE = 'The audit could not be completed because of an internal error.';

function withTimeout<T>(promise: Promise<T>, timeoutMs: number, message: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(message)), timeoutMs);
    if (typeof timer.unref === 'function') timer.unref();
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error) => {
        clearTimeout(timer);
        reject(error);
      },
    );
  });
}

export function createAuditRunner(deps: AuditRunnerDeps): AuditRunner {
  const { store, artifactStore, config } = deps;
  const ruleSet = deps.ruleSet ?? loadM1RuleSet();
  const scoringConfig = deps.scoringConfig ?? loadM1ScoringConfig();
  const module = deps.module ?? createM1Module({ ruleSet });
  const createProviders = deps.createProviders ?? (() => createRealM1Providers(config));
  const now = deps.now ?? (() => new Date());
  const idGenerator = deps.idGenerator ?? (() => crypto.randomUUID());
  const logger = deps.logger ?? silentLogger;

  async function markFailed(auditId: string, reason: string, errorName: string, startedAtMs?: number): Promise<void> {
    const failedAt = now().toISOString();
    try {
      await store.updateAudit(auditId, { status: 'failed', failedAt, updatedAt: failedAt, failureReason: reason });
      await store.addEvent({
        id: idGenerator(),
        auditId,
        type: 'audit.failed',
        at: failedAt,
        detail: { errorName, reason },
      });
    } catch (error) {
      logger.error({ auditId, moduleId: 'M1', errorName: error instanceof Error ? error.name : 'Error' }, 'could not persist audit failure');
    }
    logger.error(
      {
        auditId,
        moduleId: 'M1',
        errorName,
        ...(startedAtMs !== undefined ? { durationMs: now().getTime() - startedAtMs } : {}),
      },
      'audit failed',
    );
  }

  return {
    async run(auditId: string): Promise<void> {
      const audit = await store.getAudit(auditId);
      if (!audit) {
        logger.warn({ auditId }, 'audit job skipped: audit not found');
        return;
      }
      if (audit.status !== 'queued') {
        logger.info({ auditId, status: audit.status }, 'audit job skipped: status is not queued');
        return;
      }
      if (!audit.verification.verifiedAt) {
        await markFailed(auditId, 'Ownership verification is missing.', 'OwnershipNotVerified');
        return;
      }
      if (audit.ruleVersion !== ruleSet.ruleVersion) {
        await markFailed(auditId, RULES_CHANGED_MESSAGE, 'RuleVersionChanged');
        return;
      }
      if (!audit.moduleIds.includes(module.id)) {
        await markFailed(auditId, 'The audit does not include a supported module.', 'UnsupportedModule');
        return;
      }

      const startedAt = now();
      const startedAtIso = startedAt.toISOString();
      await store.updateAudit(auditId, { status: 'running', startedAt: startedAtIso, updatedAt: startedAtIso });
      await store.addEvent({ id: idGenerator(), auditId, type: 'audit.started', at: startedAtIso });

      try {
        const priorEntries = await store.getEvidence(auditId);
        if (!priorEntries.some((entry) => entry.module === 'OWNERSHIP')) {
          throw new Error('Ownership evidence entry is missing');
        }
        const recorder = createEvidenceRecorder({
          auditId,
          module: module.id,
          ruleVersion: ruleSet.ruleVersion,
          artifactStore,
          priorEntries,
          now,
          idGenerator,
        });
        const context: M1Context = {
          auditId,
          domain: audit.domain,
          now: () => now().toISOString(),
          idGenerator,
          recordEvidence: async (input) => (await recorder.record(input)).entry.id,
          providers: createProviders({ id: audit.id, domain: audit.domain }),
          options: { enableSmtpProbe: config.smtp.enabled },
        };

        const findings: Finding[] = await withTimeout(module.run(context), config.jobTimeoutMs, TIMEOUT_MESSAGE);
        const auditFindings: Finding[] = findings.map((finding) => ({ ...finding, auditId }));
        const score = scoreFindings({ findings: auditFindings, ruleSet, config: scoringConfig });

        let allFindings: Finding[] = auditFindings;
        let hygieneRuleVersion: string | undefined;
        if ((audit.product ?? 'audit') === 'mini') {
          const hygieneRuleSet = deps.hygieneRuleSet ?? loadBasicHygieneRuleSet();
          const hygieneFindings = await withTimeout(
            runBasicHygiene({
              auditId,
              domain: audit.domain,
              now: () => now().toISOString(),
              idGenerator,
              http: context.providers.http,
              recordEvidence: context.recordEvidence,
              ruleSet: hygieneRuleSet,
            }),
            config.jobTimeoutMs,
            TIMEOUT_MESSAGE,
          );
          allFindings = [...auditFindings, ...hygieneFindings.map((finding) => ({ ...finding, auditId }))];
          hygieneRuleVersion = hygieneRuleSet.ruleVersion;
        }

        const knownEvidenceIds = new Set(recorder.entries.map((entry) => entry.id));
        const evidenceErrors = validateFindingEvidence(allFindings, knownEvidenceIds);
        if (evidenceErrors.length > 0) throw new Error(`Evidence validation failed: ${evidenceErrors[0]}`);

        const seal = recorder.seal();
        const chainCheck = verifyLedgerChain(recorder.entries, {
          auditId,
          headHash: seal.headHash,
          entryCount: seal.entryCount,
          ruleVersion: seal.ruleVersion,
        });
        if (!chainCheck.valid) throw new Error(`Ledger validation failed: ${chainCheck.errors[0] ?? 'unknown error'}`);

        const newEntries = recorder.entries.slice(priorEntries.length);
        await store.appendEvidence(newEntries);

        const completedAt = now().toISOString();
        const completedAudit = await store.updateAudit(auditId, {
          status: 'completed',
          completedAt,
          updatedAt: completedAt,
          findings: allFindings,
          score,
          seal,
          ruleVersion: ruleSet.ruleVersion,
          moduleVersion: module.version,
          ...(hygieneRuleVersion ? { hygieneRuleVersion } : {}),
        });
        await store.addEvent({
          id: idGenerator(),
          auditId,
          type: 'audit.completed',
          at: completedAt,
          detail: {
            findingCount: allFindings.length,
            entryCount: seal.entryCount,
            overallScore: score.overall,
            scoringVersion: score.scoringVersion,
            headHash: seal.headHash,
            ...(hygieneRuleVersion ? { hygieneRuleVersion } : {}),
          },
        });
        logger.info(
          {
            auditId,
            moduleId: module.id,
            findingCount: allFindings.length,
            entryCount: seal.entryCount,
            overallScore: score.overall,
            durationMs: now().getTime() - startedAt.getTime(),
          },
          'audit completed',
        );
        if (completedAudit && deps.notifier) {
          try {
            await deps.notifier.auditCompleted(completedAudit);
          } catch (error) {
            logger.warn({ auditId, errorName: error instanceof Error ? error.name : 'Error' }, 'audit completion notification failed');
          }
        }
      } catch (error) {
        const message = error instanceof Error ? error.message : '';
        const reason = message === TIMEOUT_MESSAGE ? TIMEOUT_MESSAGE : GENERIC_FAILURE_MESSAGE;
        await markFailed(auditId, reason, error instanceof Error ? error.name : 'Error', startedAt.getTime());
      }
    },
  };
}
