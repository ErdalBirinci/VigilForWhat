import { and, asc, desc, eq, gte, lte, sql } from 'drizzle-orm';
import type { Pool } from 'pg';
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
import type { Database } from '../db/client';
import {
  auditEvents,
  auditUnlocks,
  audits,
  captchaChallenges,
  creditAccounts,
  creditPurchases,
  creditTransactions,
  evidenceEntries,
  notifications,
  ownershipVerifications,
  stripeEvents,
  suppressions,
} from '../db/schema';
import type { AuditStore, CompletePurchaseGrantInput, CompletePurchaseGrantResult, UnlockAuditInput } from './types';

type AuditRow = typeof audits.$inferSelect;
type EvidenceRow = typeof evidenceEntries.$inferSelect;
type EventRow = typeof auditEvents.$inferSelect;
type VerificationRow = typeof ownershipVerifications.$inferSelect;
type PurchaseRow = typeof creditPurchases.$inferSelect;
type AccountRow = typeof creditAccounts.$inferSelect;
type TransactionRow = typeof creditTransactions.$inferSelect;
type StripeEventRow = typeof stripeEvents.$inferSelect;
type NotificationRow = typeof notifications.$inferSelect;

function toIso(value: Date | string | null | undefined): string | undefined {
  if (value === null || value === undefined) return undefined;
  return value instanceof Date ? value.toISOString() : new Date(value).toISOString();
}

function toNullableDate(value: string | undefined): Date | null {
  return value === undefined ? null : new Date(value);
}

function toRequiredDate(value: string | null): Date;
function toRequiredDate(value: string): Date;
function toRequiredDate(value: string | null | undefined): Date {
  if (!value) throw new Error('Required date value is missing');
  return new Date(value);
}

function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

function rowToAudit(row: AuditRow): AuditRecord {
  const record: AuditRecord = {
    id: row.id,
    domain: row.domain,
    moduleIds: row.moduleIds,
    basis: row.basis,
    status: row.status,
    declarations: row.declarations,
    verification: row.verification,
    ruleVersion: row.ruleVersion,
    createdAt: toIso(row.createdAt)!,
    updatedAt: toIso(row.updatedAt)!,
    product: row.product ?? 'audit',
  };
  if (row.override) record.override = row.override;
  if (row.moduleVersion) record.moduleVersion = row.moduleVersion;
  if (row.hygieneRuleVersion) record.hygieneRuleVersion = row.hygieneRuleVersion;
  if (row.locale) record.locale = row.locale;
  if (row.notifyEmail) record.notifyEmail = row.notifyEmail;
  const unlockedAt = toIso(row.unlockedAt);
  if (unlockedAt) record.unlockedAt = unlockedAt;
  if (row.unlockedBy) record.unlockedBy = row.unlockedBy;
  if (row.findings && row.findings.length > 0) record.findings = row.findings;
  if (row.score) record.score = row.score;
  if (row.seal) record.seal = row.seal;
  const queuedAt = toIso(row.queuedAt);
  if (queuedAt) record.queuedAt = queuedAt;
  const startedAt = toIso(row.startedAt);
  if (startedAt) record.startedAt = startedAt;
  const completedAt = toIso(row.completedAt);
  if (completedAt) record.completedAt = completedAt;
  const failedAt = toIso(row.failedAt);
  if (failedAt) record.failedAt = failedAt;
  if (row.failureReason) record.failureReason = row.failureReason;
  return record;
}

function rowToEvidence(row: EvidenceRow): EvidenceEntry {
  return {
    id: row.id,
    auditId: row.auditId,
    sequence: row.sequence,
    timestamp: toIso(row.timestamp)!,
    module: row.module,
    ruleVersion: row.ruleVersion,
    source: row.source,
    requestDigest: row.requestDigest,
    responseDigest: row.responseDigest,
    artifacts: row.artifacts,
    previousHash: row.previousHash,
    entryHash: row.entryHash,
  };
}

function rowToEvent(row: EventRow): AuditEvent {
  const event: AuditEvent = { id: row.id, auditId: row.auditId, type: row.type, at: toIso(row.at)! };
  if (row.detail) event.detail = row.detail;
  return event;
}

function rowToVerification(row: VerificationRow): OwnershipVerificationRecord {
  return {
    id: row.id,
    auditId: row.auditId,
    domain: row.domain,
    method: row.method,
    verifiedAt: toIso(row.verifiedAt)!,
    proofHash: row.proofHash,
    tokenHash: row.tokenHash,
    createdAt: toIso(row.createdAt)!,
  };
}

function rowToPurchase(row: PurchaseRow): CreditPurchase {
  const purchase: CreditPurchase = {
    id: row.id,
    packId: row.packId,
    credits: row.credits,
    amountCents: row.amountCents,
    currency: row.currency,
    status: row.status,
    locale: row.locale,
    withdrawalAcknowledgedAt: toIso(row.withdrawalAcknowledgedAt)!,
    withdrawalVersion: row.withdrawalVersion,
    createdAt: toIso(row.createdAt)!,
    updatedAt: toIso(row.updatedAt)!,
  };
  if (row.stripeSessionId) purchase.stripeSessionId = row.stripeSessionId;
  if (row.stripeCheckoutUrl) purchase.stripeCheckoutUrl = row.stripeCheckoutUrl;
  if (row.stripePaymentIntentId) purchase.stripePaymentIntentId = row.stripePaymentIntentId;
  if (row.stripeCustomerId) purchase.stripeCustomerId = row.stripeCustomerId;
  if (row.invoiceId) purchase.invoiceId = row.invoiceId;
  if (row.customerEmail) purchase.customerEmail = row.customerEmail;
  if (row.accountId) purchase.accountId = row.accountId;
  const paidAt = toIso(row.paidAt);
  if (paidAt) purchase.paidAt = paidAt;
  return purchase;
}

function rowToAccount(row: AccountRow): CreditAccount {
  return {
    id: row.id,
    email: row.email,
    tokenHash: row.tokenHash,
    balance: row.balance,
    createdAt: toIso(row.createdAt)!,
    updatedAt: toIso(row.updatedAt)!,
  };
}

function rowToTransaction(row: TransactionRow): CreditTransaction {
  const transaction: CreditTransaction = {
    id: row.id,
    accountId: row.accountId,
    delta: row.delta,
    reason: row.reason,
    createdAt: toIso(row.createdAt)!,
  };
  if (row.purchaseId) transaction.purchaseId = row.purchaseId;
  if (row.auditId) transaction.auditId = row.auditId;
  return transaction;
}

function rowToStripeEvent(row: StripeEventRow): StripeEventRecord {
  const event: StripeEventRecord = { id: row.id, type: row.type, processedAt: toIso(row.processedAt)! };
  if (row.purchaseId) event.purchaseId = row.purchaseId;
  if (row.sessionId) event.sessionId = row.sessionId;
  return event;
}

function rowToNotification(row: NotificationRow): NotificationRecord {
  const record: NotificationRecord = {
    id: row.id,
    kind: row.kind,
    recipientEmail: row.recipientEmail,
    locale: row.locale,
    provider: row.provider,
    status: row.status,
    createdAt: toIso(row.createdAt)!,
  };
  if (row.auditId) record.auditId = row.auditId;
  if (row.purchaseId) record.purchaseId = row.purchaseId;
  if (row.providerMessageId) record.providerMessageId = row.providerMessageId;
  if (row.errorCode) record.errorCode = row.errorCode;
  const sentAt = toIso(row.sentAt);
  if (sentAt) record.sentAt = sentAt;
  return record;
}

export class PostgresAuditStore implements AuditStore {
  constructor(
    private readonly db: Database,
    private readonly pool: Pool,
  ) {}

  async createAudit(audit: AuditRecord): Promise<void> {
    await this.db.insert(audits).values({
      id: audit.id,
      domain: audit.domain,
      moduleIds: audit.moduleIds,
      basis: audit.basis,
      status: audit.status,
      declarations: audit.declarations,
      verification: audit.verification,
      override: audit.override ?? null,
      ruleVersion: audit.ruleVersion,
      moduleVersion: audit.moduleVersion ?? null,
      product: audit.product ?? 'audit',
      hygieneRuleVersion: audit.hygieneRuleVersion ?? null,
      locale: audit.locale ?? null,
      notifyEmail: audit.notifyEmail ?? null,
      unlockedAt: toNullableDate(audit.unlockedAt),
      unlockedBy: audit.unlockedBy ?? null,
      findings: audit.findings ?? [],
      score: audit.score ?? null,
      seal: audit.seal ?? null,
      createdAt: toRequiredDate(audit.createdAt),
      updatedAt: toRequiredDate(audit.updatedAt),
      queuedAt: toNullableDate(audit.queuedAt),
      startedAt: toNullableDate(audit.startedAt),
      completedAt: toNullableDate(audit.completedAt),
      failedAt: toNullableDate(audit.failedAt),
      failureReason: audit.failureReason ?? null,
    });
  }

  async getAudit(id: string): Promise<AuditRecord | null> {
    const rows = await this.db.select().from(audits).where(eq(audits.id, id)).limit(1);
    return rows[0] ? rowToAudit(rows[0]) : null;
  }

  async updateAudit(id: string, patch: Partial<AuditRecord>): Promise<AuditRecord | null> {
    const set: Partial<typeof audits.$inferInsert> = {
      updatedAt: new Date(patch.updatedAt ?? new Date().toISOString()),
    };
    if (patch.domain !== undefined) set.domain = patch.domain;
    if (patch.moduleIds !== undefined) set.moduleIds = patch.moduleIds;
    if (patch.basis !== undefined) set.basis = patch.basis;
    if (patch.status !== undefined) set.status = patch.status;
    if (patch.declarations !== undefined) set.declarations = patch.declarations;
    if (patch.verification !== undefined) set.verification = patch.verification;
    if (patch.override !== undefined) set.override = patch.override;
    if (patch.ruleVersion !== undefined) set.ruleVersion = patch.ruleVersion;
    if (patch.moduleVersion !== undefined) set.moduleVersion = patch.moduleVersion;
    if (patch.product !== undefined) set.product = patch.product;
    if (patch.hygieneRuleVersion !== undefined) set.hygieneRuleVersion = patch.hygieneRuleVersion;
    if (patch.locale !== undefined) set.locale = patch.locale;
    if (patch.notifyEmail !== undefined) set.notifyEmail = patch.notifyEmail;
    if (patch.unlockedAt !== undefined) set.unlockedAt = toNullableDate(patch.unlockedAt);
    if (patch.unlockedBy !== undefined) set.unlockedBy = patch.unlockedBy;
    if (patch.findings !== undefined) set.findings = patch.findings;
    if (patch.score !== undefined) set.score = patch.score;
    if (patch.seal !== undefined) set.seal = patch.seal;
    if (patch.queuedAt !== undefined) set.queuedAt = toNullableDate(patch.queuedAt);
    if (patch.startedAt !== undefined) set.startedAt = toNullableDate(patch.startedAt);
    if (patch.completedAt !== undefined) set.completedAt = toNullableDate(patch.completedAt);
    if (patch.failedAt !== undefined) set.failedAt = toNullableDate(patch.failedAt);
    if (patch.failureReason !== undefined) set.failureReason = patch.failureReason;
    const rows = await this.db.update(audits).set(set).where(eq(audits.id, id)).returning();
    return rows[0] ? rowToAudit(rows[0]) : null;
  }

  async listAudits(limit = 100): Promise<AuditRecord[]> {
    const rows = await this.db.select().from(audits).orderBy(desc(audits.createdAt)).limit(Math.max(1, Math.min(limit, 500)));
    return rows.map(rowToAudit);
  }

  async appendEvidence(entries: EvidenceEntry[]): Promise<void> {
    if (entries.length === 0) return;
    await this.db.insert(evidenceEntries).values(
      entries.map((entry) => ({
        id: entry.id,
        auditId: entry.auditId,
        sequence: entry.sequence,
        timestamp: toRequiredDate(entry.timestamp),
        module: entry.module,
        ruleVersion: entry.ruleVersion,
        source: entry.source,
        requestDigest: entry.requestDigest,
        responseDigest: entry.responseDigest,
        artifacts: entry.artifacts,
        previousHash: entry.previousHash,
        entryHash: entry.entryHash,
      })),
    );
  }

  async getEvidence(auditId: string): Promise<EvidenceEntry[]> {
    const rows = await this.db
      .select()
      .from(evidenceEntries)
      .where(eq(evidenceEntries.auditId, auditId))
      .orderBy(asc(evidenceEntries.sequence));
    return rows.map(rowToEvidence);
  }

  async addEvent(event: AuditEvent): Promise<void> {
    await this.db.insert(auditEvents).values({
      id: event.id,
      auditId: event.auditId,
      type: event.type,
      at: toRequiredDate(event.at),
      detail: event.detail ?? null,
    });
  }

  async listEvents(auditId: string): Promise<AuditEvent[]> {
    const rows = await this.db.select().from(auditEvents).where(eq(auditEvents.auditId, auditId)).orderBy(asc(auditEvents.at));
    return rows.map(rowToEvent);
  }

  async recordOwnershipVerification(record: OwnershipVerificationRecord): Promise<void> {
    await this.db.insert(ownershipVerifications).values({
      id: record.id,
      auditId: record.auditId,
      domain: record.domain,
      method: record.method,
      verifiedAt: toRequiredDate(record.verifiedAt),
      proofHash: record.proofHash,
      tokenHash: record.tokenHash,
      createdAt: toRequiredDate(record.createdAt),
    });
  }

  async listOwnershipVerifications(auditId: string): Promise<OwnershipVerificationRecord[]> {
    const rows = await this.db
      .select()
      .from(ownershipVerifications)
      .where(eq(ownershipVerifications.auditId, auditId))
      .orderBy(asc(ownershipVerifications.createdAt));
    return rows.map(rowToVerification);
  }

  async addSuppression(record: SuppressionRecord): Promise<void> {
    await this.db
      .insert(suppressions)
      .values({
        domain: record.domain,
        reason: record.reason ?? null,
        createdAt: toRequiredDate(record.createdAt),
        source: record.source,
      })
      .onConflictDoUpdate({
        target: suppressions.domain,
        set: {
          reason: record.reason ?? null,
          createdAt: toRequiredDate(record.createdAt),
          source: record.source,
        },
      });
  }

  async isSuppressed(domain: string): Promise<boolean> {
    const rows = await this.db.select({ domain: suppressions.domain }).from(suppressions).where(eq(suppressions.domain, domain)).limit(1);
    return rows.length > 0;
  }

  async createCreditPurchase(purchase: CreditPurchase): Promise<void> {
    await this.db.insert(creditPurchases).values({
      id: purchase.id,
      packId: purchase.packId,
      credits: purchase.credits,
      amountCents: purchase.amountCents,
      currency: purchase.currency,
      status: purchase.status,
      locale: purchase.locale,
      withdrawalAcknowledgedAt: toRequiredDate(purchase.withdrawalAcknowledgedAt),
      withdrawalVersion: purchase.withdrawalVersion,
      stripeSessionId: purchase.stripeSessionId ?? null,
      stripeCheckoutUrl: purchase.stripeCheckoutUrl ?? null,
      stripePaymentIntentId: purchase.stripePaymentIntentId ?? null,
      stripeCustomerId: purchase.stripeCustomerId ?? null,
      invoiceId: purchase.invoiceId ?? null,
      customerEmail: purchase.customerEmail ?? null,
      accountId: purchase.accountId ?? null,
      createdAt: toRequiredDate(purchase.createdAt),
      updatedAt: toRequiredDate(purchase.updatedAt),
      paidAt: toNullableDate(purchase.paidAt),
    });
  }

  async getCreditPurchase(id: string): Promise<CreditPurchase | null> {
    const rows = await this.db.select().from(creditPurchases).where(eq(creditPurchases.id, id)).limit(1);
    return rows[0] ? rowToPurchase(rows[0]) : null;
  }

  async getCreditPurchaseBySession(sessionId: string): Promise<CreditPurchase | null> {
    const rows = await this.db.select().from(creditPurchases).where(eq(creditPurchases.stripeSessionId, sessionId)).limit(1);
    return rows[0] ? rowToPurchase(rows[0]) : null;
  }

  async updateCreditPurchase(id: string, patch: Partial<CreditPurchase>): Promise<CreditPurchase | null> {
    const set: Partial<typeof creditPurchases.$inferInsert> = {
      updatedAt: new Date(patch.updatedAt ?? new Date().toISOString()),
    };
    if (patch.status !== undefined) set.status = patch.status;
    if (patch.stripeSessionId !== undefined) set.stripeSessionId = patch.stripeSessionId;
    if (patch.stripeCheckoutUrl !== undefined) set.stripeCheckoutUrl = patch.stripeCheckoutUrl;
    if (patch.stripePaymentIntentId !== undefined) set.stripePaymentIntentId = patch.stripePaymentIntentId;
    if (patch.stripeCustomerId !== undefined) set.stripeCustomerId = patch.stripeCustomerId;
    if (patch.invoiceId !== undefined) set.invoiceId = patch.invoiceId;
    if (patch.customerEmail !== undefined) set.customerEmail = patch.customerEmail;
    if (patch.accountId !== undefined) set.accountId = patch.accountId;
    if (patch.paidAt !== undefined) set.paidAt = toNullableDate(patch.paidAt);
    const rows = await this.db.update(creditPurchases).set(set).where(eq(creditPurchases.id, id)).returning();
    return rows[0] ? rowToPurchase(rows[0]) : null;
  }

  async getStripeEvent(id: string): Promise<StripeEventRecord | null> {
    const rows = await this.db.select().from(stripeEvents).where(eq(stripeEvents.id, id)).limit(1);
    return rows[0] ? rowToStripeEvent(rows[0]) : null;
  }

  async recordStripeEvent(event: StripeEventRecord): Promise<void> {
    await this.db
      .insert(stripeEvents)
      .values({
        id: event.id,
        type: event.type,
        processedAt: toRequiredDate(event.processedAt),
        purchaseId: event.purchaseId ?? null,
        sessionId: event.sessionId ?? null,
      })
      .onConflictDoNothing();
  }

  async completePurchaseAndGrant(input: CompletePurchaseGrantInput): Promise<CompletePurchaseGrantResult> {
    return this.db.transaction(async (tx) => {
      const purchaseRows = await tx.select().from(creditPurchases).where(eq(creditPurchases.id, input.purchaseId)).limit(1);
      const purchase = purchaseRows[0] ? rowToPurchase(purchaseRows[0]) : null;
      if (!purchase) return { applied: false, purchase: null, account: null };

      const existingEvent = await tx.select().from(stripeEvents).where(eq(stripeEvents.id, input.event.id)).limit(1);
      if (existingEvent.length > 0 || purchase.status === 'paid') {
        if (existingEvent.length === 0) {
          await tx
            .insert(stripeEvents)
            .values({
              id: input.event.id,
              type: input.event.type,
              processedAt: toRequiredDate(input.event.processedAt),
              purchaseId: input.purchaseId,
              sessionId: input.event.sessionId ?? null,
            })
            .onConflictDoNothing();
        }
        const accountRow = purchase.accountId
          ? (await tx.select().from(creditAccounts).where(eq(creditAccounts.id, purchase.accountId)).limit(1))[0]
          : undefined;
        return { applied: false, purchase, account: accountRow ? rowToAccount(accountRow) : null };
      }

      const email = normalizeEmail(input.accountEmail);
      let accountRow = (await tx.select().from(creditAccounts).where(eq(creditAccounts.email, email)).limit(1))[0];
      if (!accountRow) {
        const inserted = await tx
          .insert(creditAccounts)
          .values({
            id: input.accountId,
            email,
            tokenHash: input.accountTokenHash,
            balance: 0,
            createdAt: toRequiredDate(input.now),
            updatedAt: toRequiredDate(input.now),
          })
          .returning();
        accountRow = inserted[0]!;
      }
      const updatedAccounts = await tx
        .update(creditAccounts)
        .set({
          balance: sql`${creditAccounts.balance} + ${purchase.credits}`,
          updatedAt: toRequiredDate(input.now),
        })
        .where(eq(creditAccounts.id, accountRow.id))
        .returning();
      const account = rowToAccount(updatedAccounts[0]!);

      await tx.insert(creditTransactions).values({
        id: input.transactionId,
        accountId: account.id,
        delta: purchase.credits,
        reason: 'purchase',
        purchaseId: purchase.id,
        auditId: null,
        createdAt: toRequiredDate(input.now),
      });

      const patch = input.purchasePatch;
      const updatedPurchases = await tx
        .update(creditPurchases)
        .set({
          status: 'paid',
          accountId: account.id,
          customerEmail: email,
          stripePaymentIntentId: patch.stripePaymentIntentId ?? null,
          stripeCustomerId: patch.stripeCustomerId ?? null,
          invoiceId: patch.invoiceId ?? null,
          paidAt: toRequiredDate(patch.paidAt ?? input.now),
          updatedAt: toRequiredDate(input.now),
        })
        .where(eq(creditPurchases.id, purchase.id))
        .returning();

      await tx
        .insert(stripeEvents)
        .values({
          id: input.event.id,
          type: input.event.type,
          processedAt: toRequiredDate(input.event.processedAt),
          purchaseId: purchase.id,
          sessionId: input.event.sessionId ?? null,
        })
        .onConflictDoNothing();

      return { applied: true, purchase: rowToPurchase(updatedPurchases[0]!), account };
    });
  }

  async getCreditAccountByEmail(email: string): Promise<CreditAccount | null> {
    const rows = await this.db.select().from(creditAccounts).where(eq(creditAccounts.email, normalizeEmail(email))).limit(1);
    return rows[0] ? rowToAccount(rows[0]) : null;
  }

  async getCreditAccountById(id: string): Promise<CreditAccount | null> {
    const rows = await this.db.select().from(creditAccounts).where(eq(creditAccounts.id, id)).limit(1);
    return rows[0] ? rowToAccount(rows[0]) : null;
  }

  async listCreditTransactions(accountId: string): Promise<CreditTransaction[]> {
    const rows = await this.db
      .select()
      .from(creditTransactions)
      .where(eq(creditTransactions.accountId, accountId))
      .orderBy(asc(creditTransactions.createdAt));
    return rows.map(rowToTransaction);
  }

  async unlockAuditWithCredit(input: UnlockAuditInput): Promise<UnlockResult> {
    return this.db.transaction(async (tx) => {
      const auditRow = (await tx.select().from(audits).where(eq(audits.id, input.auditId)).limit(1).for('update'))[0];
      if (!auditRow) return { ok: false, reason: 'AUDIT_NOT_FOUND' };
      const audit = rowToAudit(auditRow);
      if ((audit.product ?? 'audit') !== 'mini') return { ok: false, reason: 'NOT_MINI' };
      if (audit.unlockedAt) return { ok: false, reason: 'ALREADY_UNLOCKED' };
      if (audit.status !== 'completed' || !audit.seal || !audit.score) return { ok: false, reason: 'REPORT_NOT_READY' };

      const accountRow = (await tx.select().from(creditAccounts).where(eq(creditAccounts.id, input.accountId)).limit(1))[0];
      if (!accountRow) return { ok: false, reason: 'ACCOUNT_NOT_FOUND' };

      const updatedAccounts = await tx
        .update(creditAccounts)
        .set({ balance: sql`${creditAccounts.balance} - 1`, updatedAt: toRequiredDate(input.now) })
        .where(and(eq(creditAccounts.id, input.accountId), gte(creditAccounts.balance, 1)))
        .returning();
      if (!updatedAccounts[0]) return { ok: false, reason: 'INSUFFICIENT_CREDITS' };
      const account = rowToAccount(updatedAccounts[0]);

      const transactionRows = await tx
        .insert(creditTransactions)
        .values({
          id: input.transactionId,
          accountId: account.id,
          delta: -1,
          reason: 'unlock',
          purchaseId: null,
          auditId: audit.id,
          createdAt: toRequiredDate(input.now),
        })
        .returning();
      const transaction = rowToTransaction(transactionRows[0]!);

      const unlockRows = await tx
        .insert(auditUnlocks)
        .values({
          id: input.unlockId,
          auditId: audit.id,
          accountId: account.id,
          tokenHash: input.tokenHash,
          creditsSpent: 1,
          transactionId: transaction.id,
          createdAt: toRequiredDate(input.now),
        })
        .returning();
      const unlockRow = unlockRows[0]!;
      const unlock: AuditUnlockRecord = {
        id: unlockRow.id,
        auditId: unlockRow.auditId,
        accountId: unlockRow.accountId,
        tokenHash: unlockRow.tokenHash,
        creditsSpent: 1,
        transactionId: unlockRow.transactionId,
        createdAt: toIso(unlockRow.createdAt)!,
      };

      const updatedAuditRows = await tx
        .update(audits)
        .set({ unlockedAt: toRequiredDate(input.now), unlockedBy: account.id, updatedAt: toRequiredDate(input.now) })
        .where(eq(audits.id, audit.id))
        .returning();

      return {
        ok: true,
        audit: rowToAudit(updatedAuditRows[0]!),
        account,
        transaction,
        unlock,
      };
    });
  }

  async addNotification(record: NotificationRecord): Promise<void> {
    await this.db.insert(notifications).values({
      id: record.id,
      kind: record.kind,
      recipientEmail: record.recipientEmail,
      locale: record.locale,
      provider: record.provider,
      status: record.status,
      auditId: record.auditId ?? null,
      purchaseId: record.purchaseId ?? null,
      providerMessageId: record.providerMessageId ?? null,
      errorCode: record.errorCode ?? null,
      createdAt: toRequiredDate(record.createdAt),
      sentAt: toNullableDate(record.sentAt),
    });
  }

  async listNotifications(limit = 100): Promise<NotificationRecord[]> {
    const rows = await this.db
      .select()
      .from(notifications)
      .orderBy(desc(notifications.createdAt))
      .limit(Math.max(1, Math.min(limit, 500)));
    return rows.map(rowToNotification);
  }

  async consumeCaptchaChallenge(id: string, expiresAt: string, now: string): Promise<boolean> {
    const nowDate = toRequiredDate(now);
    if (toRequiredDate(expiresAt).getTime() <= nowDate.getTime()) return false;
    await this.db.delete(captchaChallenges).where(lte(captchaChallenges.expiresAt, nowDate));
    const inserted = await this.db
      .insert(captchaChallenges)
      .values({ id, expiresAt: toRequiredDate(expiresAt) })
      .onConflictDoNothing()
      .returning({ id: captchaChallenges.id });
    return inserted.length > 0;
  }

  async close(): Promise<void> {
    await this.pool.end();
  }
}
