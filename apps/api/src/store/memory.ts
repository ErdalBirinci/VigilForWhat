import { mkdir, rename, writeFile } from 'node:fs/promises';
import { existsSync, readFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { randomUUID } from 'node:crypto';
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
import type { AuditStore, CompletePurchaseGrantInput, CompletePurchaseGrantResult, UnlockAuditInput } from './types';

interface StoreSnapshot {
  version: 1;
  audits: AuditRecord[];
  evidence: Record<string, EvidenceEntry[]>;
  events: AuditEvent[];
  ownershipVerifications: OwnershipVerificationRecord[];
  suppressions: SuppressionRecord[];
  creditPurchases?: CreditPurchase[];
  creditAccounts?: CreditAccount[];
  creditTransactions?: CreditTransaction[];
  stripeEvents?: StripeEventRecord[];
  notifications?: NotificationRecord[];
  auditUnlocks?: AuditUnlockRecord[];
  captchaChallenges?: Array<{ id: string; expiresAt: string }>;
}

function clone<T>(value: T): T {
  return structuredClone(value);
}

function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

/**
 * In-memory store with an optional JSON file. The JSON mode is the zero-dependency local dev store.
 * It is not intended for multi-instance production use; use PostgreSQL there.
 */
export class MemoryAuditStore implements AuditStore {
  private readonly audits = new Map<string, AuditRecord>();
  private readonly evidence = new Map<string, EvidenceEntry[]>();
  private readonly events: AuditEvent[] = [];
  private readonly ownershipVerifications: OwnershipVerificationRecord[] = [];
  private readonly suppressions = new Map<string, SuppressionRecord>();
  private readonly creditPurchases = new Map<string, CreditPurchase>();
  private readonly creditAccounts = new Map<string, CreditAccount>();
  private readonly creditTransactions: CreditTransaction[] = [];
  private readonly stripeEvents = new Map<string, StripeEventRecord>();
  private readonly notifications: NotificationRecord[] = [];
  private readonly auditUnlocks: AuditUnlockRecord[] = [];
  private readonly captchaChallenges = new Map<string, string>();
  private readonly filePath?: string;
  private persistChain: Promise<void> = Promise.resolve();

  constructor(filePath?: string) {
    this.filePath = filePath;
    if (!filePath || !existsSync(filePath)) return;
    let snapshot: StoreSnapshot;
    try {
      snapshot = JSON.parse(readFileSync(filePath, 'utf8')) as StoreSnapshot;
    } catch (error) {
      throw new Error(`Cannot read data store file ${filePath}: ${(error as Error).message}`);
    }
    if (snapshot.version !== 1) throw new Error(`Unsupported data store version in ${filePath}`);
    for (const audit of snapshot.audits ?? []) this.audits.set(audit.id, audit);
    for (const [auditId, entries] of Object.entries(snapshot.evidence ?? {})) this.evidence.set(auditId, entries);
    this.events.push(...(snapshot.events ?? []));
    this.ownershipVerifications.push(...(snapshot.ownershipVerifications ?? []));
    for (const record of snapshot.suppressions ?? []) this.suppressions.set(record.domain, record);
    for (const purchase of snapshot.creditPurchases ?? []) this.creditPurchases.set(purchase.id, purchase);
    for (const account of snapshot.creditAccounts ?? []) this.creditAccounts.set(account.id, account);
    this.creditTransactions.push(...(snapshot.creditTransactions ?? []));
    for (const event of snapshot.stripeEvents ?? []) this.stripeEvents.set(event.id, event);
    this.notifications.push(...(snapshot.notifications ?? []));
    this.auditUnlocks.push(...(snapshot.auditUnlocks ?? []));
    for (const challenge of snapshot.captchaChallenges ?? []) this.captchaChallenges.set(challenge.id, challenge.expiresAt);
  }

  private snapshot(): StoreSnapshot {
    return {
      version: 1,
      audits: [...this.audits.values()],
      evidence: Object.fromEntries(this.evidence),
      events: this.events,
      ownershipVerifications: this.ownershipVerifications,
      suppressions: [...this.suppressions.values()],
      creditPurchases: [...this.creditPurchases.values()],
      creditAccounts: [...this.creditAccounts.values()],
      creditTransactions: this.creditTransactions,
      stripeEvents: [...this.stripeEvents.values()],
      notifications: this.notifications,
      auditUnlocks: this.auditUnlocks,
      captchaChallenges: [...this.captchaChallenges.entries()].map(([id, expiresAt]) => ({ id, expiresAt })),
    };
  }

  private persist(): Promise<void> {
    if (!this.filePath) return Promise.resolve();
    const target = this.filePath;
    const payload = JSON.stringify(this.snapshot(), null, 2);
    this.persistChain = this.persistChain.then(async () => {
      await mkdir(dirname(target), { recursive: true });
      const tmp = `${target}.${process.pid}.${randomUUID()}.tmp`;
      await writeFile(tmp, payload, 'utf8');
      await rename(tmp, target);
    });
    return this.persistChain;
  }

  async createAudit(audit: AuditRecord): Promise<void> {
    if (this.audits.has(audit.id)) throw new Error(`Audit ${audit.id} already exists`);
    this.audits.set(audit.id, clone(audit));
    this.evidence.set(audit.id, []);
    await this.persist();
  }

  async getAudit(id: string): Promise<AuditRecord | null> {
    const audit = this.audits.get(id);
    return audit ? clone(audit) : null;
  }

  async updateAudit(id: string, patch: Partial<AuditRecord>): Promise<AuditRecord | null> {
    const existing = this.audits.get(id);
    if (!existing) return null;
    const updated: AuditRecord = {
      ...existing,
      ...clone(patch),
      updatedAt: patch.updatedAt ?? new Date().toISOString(),
    };
    this.audits.set(id, updated);
    await this.persist();
    return clone(updated);
  }

  async listAudits(limit = 100): Promise<AuditRecord[]> {
    return [...this.audits.values()]
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .slice(0, limit)
      .map((audit) => clone(audit));
  }

  async appendEvidence(entries: EvidenceEntry[]): Promise<void> {
    if (entries.length === 0) return;
    for (const entry of entries) {
      const list = this.evidence.get(entry.auditId) ?? [];
      if (list.some((existing) => existing.sequence === entry.sequence)) {
        throw new Error(`Evidence sequence ${entry.sequence} already exists for audit ${entry.auditId}`);
      }
      list.push(clone(entry));
      list.sort((a, b) => a.sequence - b.sequence);
      this.evidence.set(entry.auditId, list);
    }
    await this.persist();
  }

  async getEvidence(auditId: string): Promise<EvidenceEntry[]> {
    return (this.evidence.get(auditId) ?? []).slice().sort((a, b) => a.sequence - b.sequence).map((entry) => clone(entry));
  }

  async addEvent(event: AuditEvent): Promise<void> {
    this.events.push(clone(event));
    await this.persist();
  }

  async listEvents(auditId: string): Promise<AuditEvent[]> {
    return this.events.filter((event) => event.auditId === auditId).map((event) => clone(event));
  }

  async recordOwnershipVerification(record: OwnershipVerificationRecord): Promise<void> {
    this.ownershipVerifications.push(clone(record));
    await this.persist();
  }

  async listOwnershipVerifications(auditId: string): Promise<OwnershipVerificationRecord[]> {
    return this.ownershipVerifications.filter((record) => record.auditId === auditId).map((record) => clone(record));
  }

  async addSuppression(record: SuppressionRecord): Promise<void> {
    this.suppressions.set(record.domain, clone(record));
    await this.persist();
  }

  async isSuppressed(domain: string): Promise<boolean> {
    return this.suppressions.has(domain);
  }

  async createCreditPurchase(purchase: CreditPurchase): Promise<void> {
    if (this.creditPurchases.has(purchase.id)) throw new Error(`Credit purchase ${purchase.id} already exists`);
    if (purchase.stripeSessionId && [...this.creditPurchases.values()].some((item) => item.stripeSessionId === purchase.stripeSessionId)) {
      throw new Error('Stripe session is already linked to another purchase');
    }
    this.creditPurchases.set(purchase.id, clone(purchase));
    await this.persist();
  }

  async getCreditPurchase(id: string): Promise<CreditPurchase | null> {
    const purchase = this.creditPurchases.get(id);
    return purchase ? clone(purchase) : null;
  }

  async getCreditPurchaseBySession(sessionId: string): Promise<CreditPurchase | null> {
    const purchase = [...this.creditPurchases.values()].find((item) => item.stripeSessionId === sessionId);
    return purchase ? clone(purchase) : null;
  }

  async updateCreditPurchase(id: string, patch: Partial<CreditPurchase>): Promise<CreditPurchase | null> {
    const existing = this.creditPurchases.get(id);
    if (!existing) return null;
    const updated: CreditPurchase = {
      ...existing,
      ...clone(patch),
      id: existing.id,
      updatedAt: patch.updatedAt ?? new Date().toISOString(),
    };
    this.creditPurchases.set(id, updated);
    await this.persist();
    return clone(updated);
  }

  async getStripeEvent(id: string): Promise<StripeEventRecord | null> {
    const event = this.stripeEvents.get(id);
    return event ? clone(event) : null;
  }

  async recordStripeEvent(event: StripeEventRecord): Promise<void> {
    if (this.stripeEvents.has(event.id)) return;
    this.stripeEvents.set(event.id, clone(event));
    await this.persist();
  }

  async completePurchaseAndGrant(input: CompletePurchaseGrantInput): Promise<CompletePurchaseGrantResult> {
    const existing = this.creditPurchases.get(input.purchaseId);
    if (!existing) return { applied: false, purchase: null, account: null };

    if (this.stripeEvents.has(input.event.id) || existing.status === 'paid') {
      let changed = false;
      if (!this.stripeEvents.has(input.event.id)) {
        this.stripeEvents.set(input.event.id, clone(input.event));
        changed = true;
      }
      const account = existing.accountId ? this.creditAccounts.get(existing.accountId) : undefined;
      if (changed) await this.persist();
      return { applied: false, purchase: clone(existing), account: account ? clone(account) : null };
    }

    const email = normalizeEmail(input.accountEmail);
    let account = [...this.creditAccounts.values()].find((item) => item.email === email);
    if (!account) {
      account = {
        id: input.accountId,
        email,
        tokenHash: input.accountTokenHash,
        balance: 0,
        createdAt: input.now,
        updatedAt: input.now,
      };
      this.creditAccounts.set(account.id, account);
    }
    account.balance += existing.credits;
    account.updatedAt = input.now;

    const transaction: CreditTransaction = {
      id: input.transactionId,
      accountId: account.id,
      delta: existing.credits,
      reason: 'purchase',
      purchaseId: existing.id,
      createdAt: input.now,
    };
    this.creditTransactions.push(transaction);

    const updated: CreditPurchase = {
      ...existing,
      ...clone(input.purchasePatch),
      id: existing.id,
      accountId: account.id,
      customerEmail: email,
      status: 'paid',
      paidAt: input.purchasePatch.paidAt ?? input.now,
      updatedAt: input.now,
    };
    this.creditPurchases.set(updated.id, updated);
    this.stripeEvents.set(input.event.id, clone(input.event));
    await this.persist();
    return { applied: true, purchase: clone(updated), account: clone(account) };
  }

  async getCreditAccountByEmail(email: string): Promise<CreditAccount | null> {
    const normalized = normalizeEmail(email);
    const account = [...this.creditAccounts.values()].find((item) => item.email === normalized);
    return account ? clone(account) : null;
  }

  async getCreditAccountById(id: string): Promise<CreditAccount | null> {
    const account = this.creditAccounts.get(id);
    return account ? clone(account) : null;
  }

  async listCreditTransactions(accountId: string): Promise<CreditTransaction[]> {
    return this.creditTransactions
      .filter((item) => item.accountId === accountId)
      .sort((a, b) => a.createdAt.localeCompare(b.createdAt))
      .map((item) => clone(item));
  }

  async unlockAuditWithCredit(input: UnlockAuditInput): Promise<UnlockResult> {
    const audit = this.audits.get(input.auditId);
    if (!audit) return { ok: false, reason: 'AUDIT_NOT_FOUND' };
    if ((audit.product ?? 'audit') !== 'mini') return { ok: false, reason: 'NOT_MINI' };
    if (audit.unlockedAt) return { ok: false, reason: 'ALREADY_UNLOCKED' };
    if (audit.status !== 'completed' || !audit.seal || !audit.score) return { ok: false, reason: 'REPORT_NOT_READY' };
    const account = this.creditAccounts.get(input.accountId);
    if (!account) return { ok: false, reason: 'ACCOUNT_NOT_FOUND' };
    if (account.balance < 1) return { ok: false, reason: 'INSUFFICIENT_CREDITS' };

    account.balance -= 1;
    account.updatedAt = input.now;
    const transaction: CreditTransaction = {
      id: input.transactionId,
      accountId: account.id,
      delta: -1,
      reason: 'unlock',
      auditId: audit.id,
      createdAt: input.now,
    };
    this.creditTransactions.push(transaction);
    const unlock: AuditUnlockRecord = {
      id: input.unlockId,
      auditId: audit.id,
      accountId: account.id,
      tokenHash: input.tokenHash,
      creditsSpent: 1,
      transactionId: transaction.id,
      createdAt: input.now,
    };
    this.auditUnlocks.push(unlock);
    const updatedAudit: AuditRecord = {
      ...audit,
      unlockedAt: input.now,
      unlockedBy: account.id,
      updatedAt: input.now,
    };
    this.audits.set(audit.id, updatedAudit);
    await this.persist();
    return {
      ok: true,
      audit: clone(updatedAudit),
      account: clone(account),
      transaction: clone(transaction),
      unlock: clone(unlock),
    };
  }

  async addNotification(record: NotificationRecord): Promise<void> {
    this.notifications.push(clone(record));
    await this.persist();
  }

  async listNotifications(limit = 100): Promise<NotificationRecord[]> {
    return this.notifications
      .slice()
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .slice(0, limit)
      .map((record) => clone(record));
  }

  async consumeCaptchaChallenge(id: string, expiresAt: string, now: string): Promise<boolean> {
    const nowMs = Date.parse(now);
    for (const [key, value] of this.captchaChallenges) {
      if (Date.parse(value) <= nowMs) this.captchaChallenges.delete(key);
    }
    if (this.captchaChallenges.has(id)) return false;
    if (Date.parse(expiresAt) <= nowMs) return false;
    this.captchaChallenges.set(id, expiresAt);
    await this.persist();
    return true;
  }

  async close(): Promise<void> {
    await this.persistChain.catch(() => undefined);
  }
}
