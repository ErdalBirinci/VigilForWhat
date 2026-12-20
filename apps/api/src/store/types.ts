import type {
  AuditEvent,
  AuditRecord,
  AuditUnlockRecord,
  CreditAccount,
  CreditPurchase,
  CreditTransaction,
  EvidenceEntry,
  NotificationRecord,
  OwnershipVerificationRecord,
  StripeEventRecord,
  SuppressionRecord,
  UnlockResult,
} from '@vigil/core';

export interface CompletePurchaseGrantInput {
  event: StripeEventRecord;
  purchaseId: string;
  purchasePatch: Partial<CreditPurchase>;
  accountId: string;
  accountEmail: string;
  accountTokenHash: string;
  transactionId: string;
  now: string;
}

export interface CompletePurchaseGrantResult {
  applied: boolean;
  purchase: CreditPurchase | null;
  account: CreditAccount | null;
}

export interface UnlockAuditInput {
  auditId: string;
  accountId: string;
  tokenHash: string;
  transactionId: string;
  unlockId: string;
  now: string;
}

export interface AuditStore {
  createAudit(audit: AuditRecord): Promise<void>;
  getAudit(id: string): Promise<AuditRecord | null>;
  updateAudit(id: string, patch: Partial<AuditRecord>): Promise<AuditRecord | null>;
  listAudits(limit?: number): Promise<AuditRecord[]>;

  appendEvidence(entries: EvidenceEntry[]): Promise<void>;
  getEvidence(auditId: string): Promise<EvidenceEntry[]>;

  addEvent(event: AuditEvent): Promise<void>;
  listEvents(auditId: string): Promise<AuditEvent[]>;

  recordOwnershipVerification(record: OwnershipVerificationRecord): Promise<void>;
  listOwnershipVerifications(auditId: string): Promise<OwnershipVerificationRecord[]>;

  addSuppression(record: SuppressionRecord): Promise<void>;
  isSuppressed(domain: string): Promise<boolean>;

  createCreditPurchase(purchase: CreditPurchase): Promise<void>;
  getCreditPurchase(id: string): Promise<CreditPurchase | null>;
  getCreditPurchaseBySession(sessionId: string): Promise<CreditPurchase | null>;
  updateCreditPurchase(id: string, patch: Partial<CreditPurchase>): Promise<CreditPurchase | null>;

  getStripeEvent(id: string): Promise<StripeEventRecord | null>;
  recordStripeEvent(event: StripeEventRecord): Promise<void>;
  completePurchaseAndGrant(input: CompletePurchaseGrantInput): Promise<CompletePurchaseGrantResult>;

  getCreditAccountByEmail(email: string): Promise<CreditAccount | null>;
  getCreditAccountById(id: string): Promise<CreditAccount | null>;
  listCreditTransactions(accountId: string): Promise<CreditTransaction[]>;
  unlockAuditWithCredit(input: UnlockAuditInput): Promise<UnlockResult>;

  addNotification(record: NotificationRecord): Promise<void>;
  listNotifications(limit?: number): Promise<NotificationRecord[]>;

  consumeCaptchaChallenge(id: string, expiresAt: string, now: string): Promise<boolean>;

  close(): Promise<void>;
}

export type { AuditUnlockRecord };
