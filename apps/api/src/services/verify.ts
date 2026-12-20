import { verifyLedgerChain, type AuditRecord, type EvidenceEntry } from '@vigil/core';

export interface LedgerVerificationResponse {
  auditId: string;
  domain: string;
  sealed: boolean;
  valid: boolean;
  algorithm: 'sha256';
  headHash: string | null;
  computedHead: string;
  entryCount: number;
  sealedEntryCount: number | null;
  sealedAt: string | null;
  ruleVersion: string | null;
  reportRuleVersion: string;
  ruleVersionMatches: boolean;
  errors: string[];
  checkedAt: string;
}

/** Recomputes the full ledger chain from stored entries and compares it with the seal and rule version. */
export function verifyAudit(audit: AuditRecord, entries: EvidenceEntry[], now: Date = new Date()): LedgerVerificationResponse {
  const checkedAt = now.toISOString();
  if (!audit.seal) {
    const chain = verifyLedgerChain(entries, { auditId: audit.id });
    return {
      auditId: audit.id,
      domain: audit.domain,
      sealed: false,
      valid: false,
      algorithm: 'sha256',
      headHash: null,
      computedHead: chain.computedHead,
      entryCount: chain.entryCount,
      sealedEntryCount: null,
      sealedAt: null,
      ruleVersion: null,
      reportRuleVersion: audit.ruleVersion,
      ruleVersionMatches: false,
      errors: [...chain.errors, 'The audit is not sealed yet.'],
      checkedAt,
    };
  }

  const seal = audit.seal;
  const chain = verifyLedgerChain(entries, {
    auditId: audit.id,
    headHash: seal.headHash,
    entryCount: seal.entryCount,
    ruleVersion: seal.ruleVersion,
  });
  const errors = [...chain.errors];
  if (audit.ruleVersion !== seal.ruleVersion) {
    errors.push('The audit rule version does not match the sealed rule version');
  }
  if (seal.algorithm !== 'sha256') {
    errors.push('The seal uses an unsupported hash algorithm');
  }
  const ruleVersionMatches = audit.ruleVersion === seal.ruleVersion && chain.ruleVersionMatches;
  const valid = chain.valid && errors.length === 0 && ruleVersionMatches;

  return {
    auditId: audit.id,
    domain: audit.domain,
    sealed: true,
    valid,
    algorithm: 'sha256',
    headHash: seal.headHash,
    computedHead: chain.computedHead,
    entryCount: chain.entryCount,
    sealedEntryCount: seal.entryCount,
    sealedAt: seal.sealedAt,
    ruleVersion: seal.ruleVersion,
    reportRuleVersion: audit.ruleVersion,
    ruleVersionMatches,
    errors,
    checkedAt,
  };
}
