import { randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  createEvidenceRecorder,
  loadConfig,
  MemoryArtifactStore,
  silentLogger,
  type AuditRecord,
  type AuditModule,
} from '@vigil/core';
import { loadM1RuleSet, type M1Context } from '@vigil/m1-email-domain';
import { createAuditRunner } from '../src/services/runner';
import { MemoryAuditStore } from '../src/store/memory';

const ruleSet = loadM1RuleSet();
const config = loadConfig({ NODE_ENV: 'test', STORE_DRIVER: 'memory', QUEUE_DRIVER: 'memory', ARTIFACT_DRIVER: 'memory' });

function makeAudit(overrides: Partial<AuditRecord> = {}): AuditRecord {
  const nowIso = '2026-12-20T10:00:00.000Z';
  const id = randomUUID();
  return {
    id,
    domain: 'acme-corp.com',
    moduleIds: ['M1'],
    basis: 'owner',
    status: 'queued',
    declarations: { confirmPassiveOnly: true, confirmNoLegalAdvice: true },
    verification: {
      tokenExpiresAt: '2026-12-23T10:00:00.000Z',
      challengeHost: '_vigilforwhat.acme-corp.com',
      challengeValue: '',
      fileUrl: 'https://acme-corp.com/.well-known/vigilforwhat-verification.txt',
      method: 'dns_txt',
      verifiedAt: nowIso,
      proofHash: 'a'.repeat(64),
      attempts: 0,
    },
    ruleVersion: ruleSet.ruleVersion,
    moduleVersion: '1.0.0',
    createdAt: nowIso,
    updatedAt: nowIso,
    queuedAt: nowIso,
    ...overrides,
  };
}

async function seedOwnershipEvidence(store: MemoryAuditStore, artifactStore: MemoryArtifactStore, audit: AuditRecord): Promise<void> {
  const recorder = createEvidenceRecorder({
    auditId: audit.id,
    module: 'OWNERSHIP',
    ruleVersion: ruleSet.ruleVersion,
    artifactStore,
    priorEntries: [],
    now: () => new Date('2026-12-20T10:00:00.000Z'),
  });
  const { entry } = await recorder.record({
    source: 'ownership:dns_txt',
    request: { type: 'TXT', name: audit.verification.challengeHost },
    response: { matched: true },
  });
  await store.appendEvidence([entry]);
}

const hangingModule = (): AuditModule<M1Context> => ({
  id: 'M1',
  version: '1.0.0',
  requiredInputs: ['domain'],
  rules: ruleSet,
  run: () => new Promise(() => undefined),
});

describe('Audit runner lifecycle guards', () => {
  it('does nothing when the audit is not in the queued state', async () => {
    const store = new MemoryAuditStore();
    const artifactStore = new MemoryArtifactStore();
    const runner = createAuditRunner({ store, artifactStore, config, ruleSet, logger: silentLogger });
    const audit = makeAudit({ status: 'awaiting_verification' });
    await store.createAudit(audit);

    await runner.run(audit.id);

    expect((await store.getAudit(audit.id))?.status).toBe('awaiting_verification');
    expect(await store.listEvents(audit.id)).toHaveLength(0);
  });

  it('fails the audit when ownership verification is not recorded on the audit', async () => {
    const store = new MemoryAuditStore();
    const artifactStore = new MemoryArtifactStore();
    const runner = createAuditRunner({ store, artifactStore, config, ruleSet, logger: silentLogger });
    const audit = makeAudit({
      verification: {
        tokenExpiresAt: '2026-12-23T10:00:00.000Z',
        challengeHost: '_vigilforwhat.acme-corp.com',
        challengeValue: '',
        fileUrl: 'https://acme-corp.com/.well-known/vigilforwhat-verification.txt',
        attempts: 0,
      },
    });
    await store.createAudit(audit);

    await runner.run(audit.id);

    const failed = await store.getAudit(audit.id);
    expect(failed).toMatchObject({ status: 'failed', failureReason: 'Ownership verification is missing.' });
    expect((await store.listEvents(audit.id)).map((event) => event.type)).toEqual(['audit.failed']);
    expect(await store.getEvidence(audit.id)).toHaveLength(0);
  });

  it('fails the audit when the rule version in the rule set changed after creation', async () => {
    const store = new MemoryAuditStore();
    const artifactStore = new MemoryArtifactStore();
    const runner = createAuditRunner({ store, artifactStore, config, ruleSet, logger: silentLogger });
    const audit = makeAudit({ ruleVersion: 'M1-2020.01.1' });
    await store.createAudit(audit);
    await seedOwnershipEvidence(store, artifactStore, audit);

    await runner.run(audit.id);

    const failed = await store.getAudit(audit.id);
    expect(failed).toMatchObject({
      status: 'failed',
      failureReason: 'The rule set changed after this audit was created. Start a new audit.',
    });
    const events = await store.listEvents(audit.id);
    expect(events.map((event) => event.type)).toEqual(['audit.failed']);
    expect(events[0]?.detail).toMatchObject({ errorName: 'RuleVersionChanged' });
  });

  it('stops a hanging module at the job timeout and records a timeout failure', async () => {
    const store = new MemoryAuditStore();
    const artifactStore = new MemoryArtifactStore();
    const runner = createAuditRunner({
      store,
      artifactStore,
      config: { ...config, jobTimeoutMs: 25 },
      ruleSet,
      module: hangingModule(),
      logger: silentLogger,
    });
    const audit = makeAudit();
    await store.createAudit(audit);
    await seedOwnershipEvidence(store, artifactStore, audit);

    await runner.run(audit.id);

    const failed = await store.getAudit(audit.id);
    expect(failed).toMatchObject({ status: 'failed', failureReason: 'The audit job exceeded its time limit.' });
    const events = await store.listEvents(audit.id);
    expect(events.map((event) => event.type)).toEqual(['audit.started', 'audit.failed']);
    // No partial M1 evidence is appended for a failed run.
    expect((await store.getEvidence(audit.id)).map((entry) => entry.module)).toEqual(['OWNERSHIP']);
  });

  it('hides internal error details and does not append partial evidence when a module throws', async () => {
    const store = new MemoryAuditStore();
    const artifactStore = new MemoryArtifactStore();
    const failingModule: AuditModule<M1Context> = {
      id: 'M1',
      version: '1.0.0',
      requiredInputs: ['domain'],
      rules: ruleSet,
      run: async () => {
        throw new Error('database password is hunter2');
      },
    };
    const runner = createAuditRunner({ store, artifactStore, config, ruleSet, module: failingModule, logger: silentLogger });
    const audit = makeAudit();
    await store.createAudit(audit);
    await seedOwnershipEvidence(store, artifactStore, audit);

    await runner.run(audit.id);

    const failed = await store.getAudit(audit.id);
    expect(failed?.status).toBe('failed');
    expect(failed?.failureReason).toBe('The audit could not be completed because of an internal error.');
    expect(JSON.stringify(failed)).not.toContain('hunter2');
    expect(await store.getEvidence(audit.id)).toHaveLength(1);
  });

  it('fails cleanly when the ownership evidence entry is missing, even if verification is recorded', async () => {
    const store = new MemoryAuditStore();
    const artifactStore = new MemoryArtifactStore();
    const runner = createAuditRunner({ store, artifactStore, config, ruleSet, module: hangingModule(), logger: silentLogger });
    const audit = makeAudit();
    await store.createAudit(audit);

    await runner.run(audit.id);

    const failed = await store.getAudit(audit.id);
    expect(failed?.status).toBe('failed');
    expect(failed?.failureReason).toBe('The audit could not be completed because of an internal error.');
    expect(await store.getEvidence(audit.id)).toHaveLength(0);
  });
});
