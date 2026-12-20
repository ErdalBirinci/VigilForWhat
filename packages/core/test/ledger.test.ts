import { describe, expect, it } from 'vitest';
import {
  GENESIS_HASH,
  LedgerIntegrityError,
  MemoryArtifactStore,
  canonicalize,
  computeEntryHash,
  createEvidenceRecorder,
  sha256Hex,
  verifyLedgerChain,
} from '../src';

function fixedClock() {
  let tick = 0;
  const start = Date.parse('2026-12-20T10:00:00.000Z');
  return () => new Date(start + tick++ * 1000);
}

function idSequence(prefix: string) {
  let counter = 0;
  return () => `${prefix}-${++counter}`;
}

describe('canonicalize', () => {
  it('sorts object keys recursively and is stable', () => {
    const a = canonicalize({ b: 1, a: { z: true, y: [3, { d: 4, c: 5 }] }, u: undefined });
    const b = canonicalize({ a: { y: [3, { c: 5, d: 4 }], z: true }, b: 1 });
    expect(a).toBe(b);
    expect(a).toBe('{"a":{"y":[3,{"c":5,"d":4}],"z":true},"b":1}');
    expect(sha256Hex(a)).toHaveLength(64);
  });
});

describe('evidence ledger', () => {
  it('chains entries, stores artefacts by hash and seals the head', async () => {
    const artifacts = new MemoryArtifactStore();
    const recorder = createEvidenceRecorder({
      auditId: 'audit-1',
      module: 'M1',
      ruleVersion: 'M1-test',
      artifactStore: artifacts,
      now: fixedClock(),
      idGenerator: idSequence('e'),
    });

    const first = await recorder.record({
      source: 'dns:txt',
      request: { name: 'acme-corp.com', type: 'TXT' },
      response: { records: [['v=spf1 -all']] },
      artifacts: [{ name: 'dns-txt.json', mediaType: 'application/json', content: '{"records":[["v=spf1 -all"]]}' }],
    });
    const second = await recorder.record({
      source: 'dns:dmarc',
      request: { type: 'TXT', name: '_dmarc.acme-corp.com' },
      response: { records: [['v=DMARC1; p=reject']] },
    });

    expect(first.entry.sequence).toBe(1);
    expect(first.entry.previousHash).toBe(GENESIS_HASH);
    expect(second.entry.previousHash).toBe(first.entry.entryHash);
    expect(first.artifacts).toHaveLength(1);
    const stored = await artifacts.get(first.artifacts[0]!.hash);
    expect(Buffer.from(stored!).toString('utf8')).toContain('v=spf1 -all');
    expect(sha256Hex('{"records":[["v=spf1 -all"]]}')).toBe(first.artifacts[0]!.hash);

    const seal = recorder.seal();
    expect(seal.headHash).toBe(second.entry.entryHash);
    expect(seal.entryCount).toBe(2);
    expect(seal.ruleVersion).toBe('M1-test');

    const verification = verifyLedgerChain(recorder.entries, {
      auditId: 'audit-1',
      headHash: seal.headHash,
      entryCount: seal.entryCount,
      ruleVersion: seal.ruleVersion,
    });
    expect(verification.valid).toBe(true);
    expect(verification.errors).toEqual([]);
    expect(verification.computedHead).toBe(seal.headHash);
  });

  it('detects a changed response digest and a broken link', async () => {
    const recorder = createEvidenceRecorder({
      auditId: 'audit-1',
      module: 'M1',
      ruleVersion: 'M1-test',
      artifactStore: new MemoryArtifactStore(),
      now: fixedClock(),
      idGenerator: idSequence('e'),
    });
    await recorder.record({ source: 'a', request: {}, response: { ok: true } });
    await recorder.record({ source: 'b', request: {}, response: { ok: true } });
    await recorder.record({ source: 'c', request: {}, response: { ok: true } });

    const sealed = verifyLedgerChain(recorder.entries);
    expect(sealed.valid).toBe(true);

    const tampered = recorder.entries.map((entry) => ({ ...entry }));
    tampered[1] = { ...tampered[1]!, responseDigest: 'f'.repeat(64) };
    const result = verifyLedgerChain(tampered);
    expect(result.valid).toBe(false);
    expect(result.errors).toEqual(['entry 2: entryHash does not match the entry contents']);

    // Re-hashing the changed entry breaks the next link. Re-hashing all later entries still breaks the seal.
    const rehashed = tampered.map((entry) => ({ ...entry }));
    rehashed[1]!.entryHash = computeEntryHash(rehashed[1]!);
    const brokenLink = verifyLedgerChain(rehashed);
    expect(brokenLink.valid).toBe(false);
    expect(brokenLink.errors.some((error) => error.includes('entry 3: previousHash'))).toBe(true);

    rehashed[2]!.previousHash = rehashed[1]!.entryHash;
    rehashed[2]!.entryHash = computeEntryHash(rehashed[2]!);
    const stillInvalid = verifyLedgerChain(rehashed, { headHash: recorder.seal().headHash });
    expect(stillInvalid.valid).toBe(false);
    expect(stillInvalid.errors).toContain('Ledger head hash does not match the sealed head hash');

    const ruleMismatch = verifyLedgerChain(recorder.entries, { ruleVersion: 'other' });
    expect(ruleMismatch.ruleVersionMatches).toBe(false);
    expect(ruleMismatch.valid).toBe(false);
  });

  it('refuses to extend or seal a damaged chain', async () => {
    const recorder = createEvidenceRecorder({
      auditId: 'audit-1',
      module: 'M1',
      ruleVersion: 'M1-test',
      artifactStore: new MemoryArtifactStore(),
      now: fixedClock(),
    });
    await recorder.record({ source: 'a', request: {}, response: { ok: true } });
    const damaged = [{ ...recorder.entries[0]!, responseDigest: '0'.repeat(64) }];
    expect(() =>
      createEvidenceRecorder({
        auditId: 'audit-1',
        module: 'M1',
        ruleVersion: 'M1-test',
        artifactStore: new MemoryArtifactStore(),
        priorEntries: damaged,
      }),
    ).toThrow(LedgerIntegrityError);
    expect(() =>
      createEvidenceRecorder({
        auditId: 'other-audit',
        module: 'M1',
        ruleVersion: 'M1-test',
        artifactStore: new MemoryArtifactStore(),
        priorEntries: recorder.entries,
      }),
    ).toThrow(LedgerIntegrityError);
  });

  it('produces an empty chain seal only for zero entries', () => {
    const recorder = createEvidenceRecorder({
      auditId: 'audit-1',
      module: 'M1',
      ruleVersion: 'M1-test',
      artifactStore: new MemoryArtifactStore(),
    });
    const seal = recorder.seal();
    expect(seal.headHash).toBe(GENESIS_HASH);
    expect(seal.entryCount).toBe(0);
  });
});
