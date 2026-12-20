import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import type { AuditEvent, AuditRecord, EvidenceEntry, OwnershipVerificationRecord } from '@vigil/core';
import { MemoryAuditStore } from '../src/store/memory';

const tempDirs: string[] = [];

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await rm(dir, { recursive: true, force: true });
  }
});

function sampleAudit(id: string): AuditRecord {
  return {
    id,
    domain: 'acme-corp.com',
    moduleIds: ['M1'],
    basis: 'owner',
    status: 'awaiting_verification',
    declarations: { confirmPassiveOnly: true, confirmNoLegalAdvice: true },
    verification: {
      token: 'vfw_test-token-value',
      tokenExpiresAt: '2026-12-23T10:00:00.000Z',
      challengeHost: '_vigilforwhat.acme-corp.com',
      challengeValue: 'vigilforwhat-verification=vfw_test-token-value',
      fileUrl: 'https://acme-corp.com/.well-known/vigilforwhat-verification.txt',
      attempts: 0,
    },
    ruleVersion: 'M1-2026.12.1',
    createdAt: '2026-12-20T10:00:00.000Z',
    updatedAt: '2026-12-20T10:00:00.000Z',
  };
}

function sampleEvidence(auditId: string, sequence: number, previousHash: string, entryHash: string): EvidenceEntry {
  return {
    id: randomUUID(),
    auditId,
    sequence,
    timestamp: '2026-12-20T10:00:00.000Z',
    module: 'OWNERSHIP',
    ruleVersion: 'M1-2026.12.1',
    source: 'ownership:dns_txt',
    requestDigest: 'a'.repeat(64),
    responseDigest: 'b'.repeat(64),
    artifacts: [],
    previousHash,
    entryHash,
  };
}

describe('JSON file audit store', () => {
  it('persists audits, evidence, events, ownership verifications and suppressions across reopen', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'vigil-store-'));
    tempDirs.push(dir);
    const filePath = join(dir, 'nested', 'store.json');
    const auditId = randomUUID();
    const store = new MemoryAuditStore(filePath);

    await store.createAudit(sampleAudit(auditId));
    await store.updateAudit(auditId, { status: 'queued', queuedAt: '2026-12-20T10:00:05.000Z' });
    await store.appendEvidence([sampleEvidence(auditId, 1, '0'.repeat(64), 'c'.repeat(64)), sampleEvidence(auditId, 2, 'c'.repeat(64), 'd'.repeat(64))]);
    const event: AuditEvent = { id: randomUUID(), auditId, type: 'audit.created', at: '2026-12-20T10:00:00.000Z' };
    await store.addEvent(event);
    const ownership: OwnershipVerificationRecord = {
      id: randomUUID(),
      auditId,
      domain: 'acme-corp.com',
      method: 'dns_txt',
      verifiedAt: '2026-12-20T10:00:05.000Z',
      proofHash: 'e'.repeat(64),
      tokenHash: 'f'.repeat(64),
      createdAt: '2026-12-20T10:00:05.000Z',
    };
    await store.recordOwnershipVerification(ownership);
    await store.addSuppression({ domain: 'optout-test.com', reason: 'Owner request', createdAt: '2026-12-20T10:00:06.000Z', source: 'opt_out_page' });
    await store.close();

    const reopened = new MemoryAuditStore(filePath);
    expect(await reopened.getAudit(auditId)).toMatchObject({ id: auditId, domain: 'acme-corp.com', status: 'queued' });
    expect((await reopened.getEvidence(auditId)).map((entry) => entry.sequence)).toEqual([1, 2]);
    expect(await reopened.listEvents(auditId)).toEqual([event]);
    expect(await reopened.listOwnershipVerifications(auditId)).toEqual([ownership]);
    expect(await reopened.isSuppressed('optout-test.com')).toBe(true);
    expect(await reopened.listAudits(10)).toHaveLength(1);
    await reopened.close();
  });

  it('returns defensive copies and rejects duplicate audits and duplicate evidence sequences', async () => {
    const store = new MemoryAuditStore();
    const auditId = randomUUID();
    const audit = sampleAudit(auditId);
    await store.createAudit(audit);

    await expect(store.createAudit(audit)).rejects.toThrow('already exists');

    const fetched = await store.getAudit(auditId);
    expect(fetched).not.toBeNull();
    fetched!.domain = 'mutated.example';
    (await store.getAudit(auditId))!.verification.attempts = 99;
    const fresh = await store.getAudit(auditId);
    expect(fresh?.domain).toBe('acme-corp.com');
    expect(fresh?.verification.attempts).toBe(0);

    await store.appendEvidence([sampleEvidence(auditId, 1, '0'.repeat(64), 'a'.repeat(64))]);
    await expect(store.appendEvidence([sampleEvidence(auditId, 1, '0'.repeat(64), 'b'.repeat(64))])).rejects.toThrow('already exists');

    expect(await store.updateAudit(randomUUID(), { status: 'failed' })).toBeNull();
    expect(await store.getAudit(randomUUID())).toBeNull();
    expect(await store.getEvidence(randomUUID())).toEqual([]);
    expect(await store.isSuppressed('never-suppressed.com')).toBe(false);
    await store.close();
  });

  it('lists audits newest first and honours the limit', async () => {
    const store = new MemoryAuditStore();
    const first = sampleAudit(randomUUID());
    first.createdAt = '2026-12-20T08:00:00.000Z';
    const second = sampleAudit(randomUUID());
    second.createdAt = '2026-12-20T09:00:00.000Z';
    const third = sampleAudit(randomUUID());
    third.createdAt = '2026-12-20T10:00:00.000Z';
    await store.createAudit(first);
    await store.createAudit(second);
    await store.createAudit(third);

    expect((await store.listAudits()).map((audit) => audit.id)).toEqual([third.id, second.id, first.id]);
    expect((await store.listAudits(2)).map((audit) => audit.id)).toEqual([third.id, second.id]);
    await store.close();
  });
});
