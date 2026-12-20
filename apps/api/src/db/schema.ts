import { index, integer, jsonb, pgTable, primaryKey, text, timestamp, uniqueIndex, uuid } from 'drizzle-orm/pg-core';
import type {
  AdminOverride,
  AuditBasis,
  AuditDeclarations,
  AuditProduct,
  AuditStatus,
  AuditVerificationState,
  CreditPurchaseStatus,
  CreditTransactionReason,
  EvidenceArtifactRef,
  Finding,
  LedgerSeal,
  NotificationKind,
  NotificationStatus,
  ScoreResult,
} from '@vigil/core';

const createdAt = () => timestamp('created_at', { withTimezone: true, mode: 'date' }).notNull().defaultNow();
const updatedAt = () => timestamp('updated_at', { withTimezone: true, mode: 'date' }).notNull().defaultNow();

export const audits = pgTable(
  'audits',
  {
    id: uuid('id').primaryKey(),
    domain: text('domain').notNull(),
    moduleIds: jsonb('module_ids').$type<string[]>().notNull(),
    basis: text('basis').$type<AuditBasis>().notNull(),
    status: text('status').$type<AuditStatus>().notNull(),
    declarations: jsonb('declarations').$type<AuditDeclarations>().notNull(),
    verification: jsonb('verification').$type<AuditVerificationState>().notNull(),
    override: jsonb('override').$type<AdminOverride>(),
    ruleVersion: text('rule_version').notNull(),
    moduleVersion: text('module_version'),
    product: text('product').$type<AuditProduct>().default('audit').notNull(),
    hygieneRuleVersion: text('hygiene_rule_version'),
    locale: text('locale').$type<'en' | 'tr'>(),
    notifyEmail: text('notify_email'),
    unlockedAt: timestamp('unlocked_at', { withTimezone: true, mode: 'date' }),
    unlockedBy: text('unlocked_by'),
    findings: jsonb('findings').$type<Finding[]>().default([]).notNull(),
    score: jsonb('score').$type<ScoreResult>(),
    seal: jsonb('seal').$type<LedgerSeal>(),
    createdAt: timestamp('created_at', { withTimezone: true, mode: 'date' }).notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true, mode: 'date' }).notNull(),
    queuedAt: timestamp('queued_at', { withTimezone: true, mode: 'date' }),
    startedAt: timestamp('started_at', { withTimezone: true, mode: 'date' }),
    completedAt: timestamp('completed_at', { withTimezone: true, mode: 'date' }),
    failedAt: timestamp('failed_at', { withTimezone: true, mode: 'date' }),
    failureReason: text('failure_reason'),
  },
  (table) => [index('audits_domain_created_idx').on(table.domain, table.createdAt), index('audits_status_idx').on(table.status)],
);

export const evidenceEntries = pgTable(
  'evidence_entries',
  {
    id: uuid('id').primaryKey(),
    auditId: uuid('audit_id')
      .notNull()
      .references(() => audits.id, { onDelete: 'cascade' }),
    sequence: integer('sequence').notNull(),
    timestamp: timestamp('timestamp', { withTimezone: true, mode: 'date' }).notNull(),
    module: text('module').notNull(),
    ruleVersion: text('rule_version').notNull(),
    source: text('source').notNull(),
    requestDigest: text('request_digest').notNull(),
    responseDigest: text('response_digest').notNull(),
    artifacts: jsonb('artifacts').$type<EvidenceArtifactRef[]>().notNull(),
    previousHash: text('previous_hash').notNull(),
    entryHash: text('entry_hash').notNull(),
  },
  (table) => [
    uniqueIndex('evidence_entries_audit_sequence_idx').on(table.auditId, table.sequence),
    index('evidence_entries_audit_idx').on(table.auditId),
  ],
);

export const auditEvents = pgTable(
  'audit_events',
  {
    id: uuid('id').primaryKey(),
    auditId: uuid('audit_id')
      .notNull()
      .references(() => audits.id, { onDelete: 'cascade' }),
    type: text('type').notNull(),
    at: timestamp('at', { withTimezone: true, mode: 'date' }).notNull(),
    detail: jsonb('detail').$type<Record<string, unknown>>(),
  },
  (table) => [index('audit_events_audit_idx').on(table.auditId)],
);

export const ownershipVerifications = pgTable(
  'ownership_verifications',
  {
    id: uuid('id').primaryKey(),
    auditId: uuid('audit_id')
      .notNull()
      .references(() => audits.id, { onDelete: 'cascade' }),
    domain: text('domain').notNull(),
    method: text('method').$type<'dns_txt' | 'well_known_file'>().notNull(),
    verifiedAt: timestamp('verified_at', { withTimezone: true, mode: 'date' }).notNull(),
    proofHash: text('proof_hash').notNull(),
    tokenHash: text('token_hash').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true, mode: 'date' }).notNull(),
  },
  (table) => [index('ownership_verifications_audit_idx').on(table.auditId)],
);

export const suppressions = pgTable('suppressions', {
  domain: text('domain').primaryKey(),
  reason: text('reason'),
  createdAt: timestamp('created_at', { withTimezone: true, mode: 'date' }).notNull(),
  source: text('source').$type<'opt_out_page' | 'abuse_report' | 'admin'>().notNull(),
});

// ---- Accounts, workspaces, billing and governance (schema prepared in Phase 0; APIs arrive in later phases) ----

export const users = pgTable('users', {
  id: uuid('id').primaryKey(),
  email: text('email').notNull().unique(),
  createdAt: createdAt(),
  updatedAt: updatedAt(),
});

export const workspaces = pgTable('workspaces', {
  id: uuid('id').primaryKey(),
  name: text('name').notNull(),
  createdAt: createdAt(),
  updatedAt: updatedAt(),
});

export const workspaceMembers = pgTable(
  'workspace_members',
  {
    workspaceId: uuid('workspace_id')
      .notNull()
      .references(() => workspaces.id, { onDelete: 'cascade' }),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    role: text('role').$type<'owner' | 'analyst' | 'viewer'>().notNull(),
    createdAt: createdAt(),
  },
  (table) => [primaryKey({ columns: [table.workspaceId, table.userId] })],
);

export const apiKeys = pgTable(
  'api_keys',
  {
    id: uuid('id').primaryKey(),
    workspaceId: uuid('workspace_id')
      .notNull()
      .references(() => workspaces.id, { onDelete: 'cascade' }),
    name: text('name').notNull(),
    keyPrefix: text('key_prefix').notNull(),
    keyHash: text('key_hash').notNull().unique(),
    createdAt: createdAt(),
    revokedAt: timestamp('revoked_at', { withTimezone: true, mode: 'date' }),
  },
  (table) => [index('api_keys_workspace_idx').on(table.workspaceId)],
);

export const creditLedger = pgTable(
  'credit_ledger',
  {
    id: uuid('id').primaryKey(),
    workspaceId: uuid('workspace_id')
      .notNull()
      .references(() => workspaces.id, { onDelete: 'cascade' }),
    delta: integer('delta').notNull(),
    reason: text('reason').notNull(),
    auditId: uuid('audit_id'),
    createdAt: createdAt(),
  },
  (table) => [index('credit_ledger_workspace_idx').on(table.workspaceId)],
);

export const subscriptions = pgTable(
  'subscriptions',
  {
    id: uuid('id').primaryKey(),
    workspaceId: uuid('workspace_id')
      .notNull()
      .references(() => workspaces.id, { onDelete: 'cascade' }),
    plan: text('plan').notNull(),
    status: text('status').notNull(),
    stripeCustomerId: text('stripe_customer_id'),
    stripeSubscriptionId: text('stripe_subscription_id').unique(),
    currentPeriodEnd: timestamp('current_period_end', { withTimezone: true, mode: 'date' }),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (table) => [index('subscriptions_workspace_idx').on(table.workspaceId)],
);

export const abuseReports = pgTable('abuse_reports', {
  id: uuid('id').primaryKey(),
  domain: text('domain').notNull(),
  message: text('message').notNull(),
  status: text('status').$type<'open' | 'triaged' | 'closed'>().notNull().default('open'),
  createdAt: createdAt(),
});

export const blocklistOverrides = pgTable(
  'blocklist_overrides',
  {
    id: uuid('id').primaryKey(),
    auditId: uuid('audit_id')
      .notNull()
      .references(() => audits.id, { onDelete: 'cascade' }),
    domain: text('domain').notNull(),
    reason: text('reason').notNull(),
    actor: text('actor').notNull().default('admin'),
    createdAt: createdAt(),
  },
  (table) => [index('blocklist_overrides_audit_idx').on(table.auditId)],
);

// ---- Phase 2: credits, billing, notifications and short-lived CAPTCHA state ----

export const creditAccounts = pgTable('credit_accounts', {
  id: uuid('id').primaryKey(),
  email: text('email').notNull().unique(),
  tokenHash: text('token_hash').notNull(),
  balance: integer('balance').notNull().default(0),
  createdAt: createdAt(),
  updatedAt: updatedAt(),
});

export const creditPurchases = pgTable(
  'credit_purchases',
  {
    id: uuid('id').primaryKey(),
    packId: text('pack_id').notNull(),
    credits: integer('credits').notNull(),
    amountCents: integer('amount_cents').notNull(),
    currency: text('currency').notNull(),
    status: text('status').$type<CreditPurchaseStatus>().notNull(),
    locale: text('locale').$type<'en' | 'tr'>().notNull(),
    withdrawalAcknowledgedAt: timestamp('withdrawal_acknowledged_at', { withTimezone: true, mode: 'date' }).notNull(),
    withdrawalVersion: text('withdrawal_version').notNull(),
    stripeSessionId: text('stripe_session_id').unique(),
    stripeCheckoutUrl: text('stripe_checkout_url'),
    stripePaymentIntentId: text('stripe_payment_intent_id'),
    stripeCustomerId: text('stripe_customer_id'),
    invoiceId: text('invoice_id'),
    customerEmail: text('customer_email'),
    accountId: uuid('account_id').references(() => creditAccounts.id),
    createdAt: timestamp('created_at', { withTimezone: true, mode: 'date' }).notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true, mode: 'date' }).notNull(),
    paidAt: timestamp('paid_at', { withTimezone: true, mode: 'date' }),
  },
  (table) => [index('credit_purchases_account_idx').on(table.accountId)],
);

export const creditTransactions = pgTable(
  'credit_transactions',
  {
    id: uuid('id').primaryKey(),
    accountId: uuid('account_id')
      .notNull()
      .references(() => creditAccounts.id, { onDelete: 'cascade' }),
    delta: integer('delta').notNull(),
    reason: text('reason').$type<CreditTransactionReason>().notNull(),
    purchaseId: uuid('purchase_id'),
    auditId: uuid('audit_id'),
    createdAt: timestamp('created_at', { withTimezone: true, mode: 'date' }).notNull(),
  },
  (table) => [index('credit_transactions_account_idx').on(table.accountId)],
);

export const stripeEvents = pgTable('stripe_events', {
  id: text('id').primaryKey(),
  type: text('type').notNull(),
  processedAt: timestamp('processed_at', { withTimezone: true, mode: 'date' }).notNull(),
  purchaseId: uuid('purchase_id'),
  sessionId: text('session_id'),
});

export const notifications = pgTable(
  'notifications',
  {
    id: uuid('id').primaryKey(),
    kind: text('kind').$type<NotificationKind>().notNull(),
    recipientEmail: text('recipient_email').notNull(),
    locale: text('locale').$type<'en' | 'tr'>().notNull(),
    provider: text('provider').$type<'resend' | 'memory' | 'disabled'>().notNull(),
    status: text('status').$type<NotificationStatus>().notNull(),
    auditId: uuid('audit_id'),
    purchaseId: uuid('purchase_id'),
    providerMessageId: text('provider_message_id'),
    errorCode: text('error_code'),
    createdAt: createdAt(),
    sentAt: timestamp('sent_at', { withTimezone: true, mode: 'date' }),
  },
  (table) => [index('notifications_created_idx').on(table.createdAt)],
);

export const auditUnlocks = pgTable(
  'audit_unlocks',
  {
    id: uuid('id').primaryKey(),
    auditId: uuid('audit_id')
      .notNull()
      .references(() => audits.id, { onDelete: 'cascade' }),
    accountId: uuid('account_id')
      .notNull()
      .references(() => creditAccounts.id, { onDelete: 'cascade' }),
    tokenHash: text('token_hash').notNull(),
    creditsSpent: integer('credits_spent').notNull().default(1),
    transactionId: uuid('transaction_id').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true, mode: 'date' }).notNull(),
  },
  (table) => [index('audit_unlocks_audit_idx').on(table.auditId), index('audit_unlocks_account_idx').on(table.accountId)],
);

export const captchaChallenges = pgTable(
  'captcha_challenges',
  {
    id: text('id').primaryKey(),
    expiresAt: timestamp('expires_at', { withTimezone: true, mode: 'date' }).notNull(),
  },
  (table) => [index('captcha_challenges_expires_idx').on(table.expiresAt)],
);
