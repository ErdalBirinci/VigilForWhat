import { randomUUID } from 'node:crypto';
import { canonicalize, sha256Hex } from './canonical';
import type { ArtifactStore } from './artifacts';
import type { EvidenceArtifactRef, EvidenceEntry, EvidenceRecordInput, LedgerSeal } from './types';

export const GENESIS_HASH = '0'.repeat(64);

export class LedgerIntegrityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'LedgerIntegrityError';
  }
}

type LedgerEntryFields = Omit<EvidenceEntry, 'entryHash'> & { entryHash?: string };

export function computeEntryHash(entry: LedgerEntryFields): string {
  const { entryHash: _ignored, ...rest } = entry;
  return sha256Hex(canonicalize(rest));
}

export interface VerifyLedgerExpected {
  auditId?: string;
  headHash?: string;
  entryCount?: number;
  ruleVersion?: string;
}

export interface LedgerVerificationResult {
  valid: boolean;
  computedHead: string;
  entryCount: number;
  errors: string[];
  ruleVersionMatches: boolean;
}

/** Recomputes the whole hash chain. Any change to an entry breaks its hash and every later link. */
export function verifyLedgerChain(entries: EvidenceEntry[], expected: VerifyLedgerExpected = {}): LedgerVerificationResult {
  const errors: string[] = [];
  let previousHash = GENESIS_HASH;
  const auditId = expected.auditId ?? entries[0]?.auditId;

  entries.forEach((entry, index) => {
    const label = `entry ${index + 1}`;
    if (entry.sequence !== index + 1) {
      errors.push(`${label}: sequence ${entry.sequence} does not match position ${index + 1}`);
    }
    if (entry.previousHash !== previousHash) {
      errors.push(`${label}: previousHash does not match the preceding entry hash`);
    }
    if (auditId && entry.auditId !== auditId) {
      errors.push(`${label}: auditId does not match`);
    }
    if (!/^[a-f0-9]{64}$/.test(entry.entryHash)) {
      errors.push(`${label}: entryHash is not a SHA-256 hex digest`);
    }
    const recomputed = computeEntryHash(entry);
    if (recomputed !== entry.entryHash) {
      errors.push(`${label}: entryHash does not match the entry contents`);
    }
    previousHash = entry.entryHash;
  });

  const computedHead = entries.length > 0 ? entries[entries.length - 1]!.entryHash : GENESIS_HASH;
  const ruleVersionMatches = expected.ruleVersion ? entries.every((entry) => entry.ruleVersion === expected.ruleVersion) : true;

  if (expected.headHash !== undefined && computedHead !== expected.headHash) {
    errors.push('Ledger head hash does not match the sealed head hash');
  }
  if (expected.entryCount !== undefined && entries.length !== expected.entryCount) {
    errors.push(`Entry count ${entries.length} does not match the sealed entry count ${expected.entryCount}`);
  }
  if (!ruleVersionMatches) {
    errors.push('Ledger entries do not all carry the sealed rule version');
  }

  return { valid: errors.length === 0, computedHead, entryCount: entries.length, errors, ruleVersionMatches };
}

/** Seals the chain: the seal records the final entry hash as the head. */
export function sealLedger(entries: EvidenceEntry[], options: { ruleVersion: string; now?: () => Date }): LedgerSeal {
  const verification = verifyLedgerChain(entries, { ruleVersion: options.ruleVersion });
  if (!verification.valid) {
    throw new LedgerIntegrityError(`Cannot seal ledger: ${verification.errors.join('; ')}`);
  }
  return {
    sealedAt: (options.now ?? (() => new Date()))().toISOString(),
    headHash: verification.computedHead,
    entryCount: verification.entryCount,
    ruleVersion: options.ruleVersion,
    algorithm: 'sha256',
  };
}

export interface EvidenceRecorderOptions {
  auditId: string;
  module: string;
  ruleVersion: string;
  artifactStore: ArtifactStore;
  priorEntries?: EvidenceEntry[];
  now?: () => Date;
  idGenerator?: () => string;
}

export interface EvidenceRecorder {
  readonly entries: EvidenceEntry[];
  record(input: EvidenceRecordInput): Promise<{ entry: EvidenceEntry; artifacts: EvidenceArtifactRef[] }>;
  seal(): LedgerSeal;
}

export function createEvidenceRecorder(options: EvidenceRecorderOptions): EvidenceRecorder {
  const now = options.now ?? (() => new Date());
  const idGenerator = options.idGenerator ?? randomUUID;
  const prior = options.priorEntries ?? [];
  const priorCheck = verifyLedgerChain(prior, { auditId: options.auditId });
  if (!priorCheck.valid) {
    throw new LedgerIntegrityError(`Existing ledger is invalid: ${priorCheck.errors.join('; ')}`);
  }
  const entries: EvidenceEntry[] = prior.map((entry) => ({ ...entry, artifacts: entry.artifacts.map((a) => ({ ...a })) }));

  return {
    entries,
    async record(input: EvidenceRecordInput) {
      const artifacts: EvidenceArtifactRef[] = [];
      for (const artifact of input.artifacts ?? []) {
        artifacts.push(await options.artifactStore.put(artifact.content, { name: artifact.name, mediaType: artifact.mediaType }));
      }
      const previousHash = entries.length > 0 ? entries[entries.length - 1]!.entryHash : GENESIS_HASH;
      const fields: LedgerEntryFields = {
        id: idGenerator(),
        auditId: options.auditId,
        sequence: entries.length + 1,
        timestamp: now().toISOString(),
        module: options.module,
        ruleVersion: options.ruleVersion,
        source: input.source,
        requestDigest: sha256Hex(canonicalize(input.request)),
        responseDigest: sha256Hex(canonicalize(input.response)),
        artifacts,
        previousHash,
      };
      const entry: EvidenceEntry = { ...fields, entryHash: computeEntryHash(fields) };
      entries.push(entry);
      return { entry, artifacts };
    },
    seal() {
      return sealLedger(entries, { ruleVersion: options.ruleVersion, now });
    },
  };
}
