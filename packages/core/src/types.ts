export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type Confidence = 'high' | 'medium' | 'low';

export const FRAMEWORKS = ['NIS2', 'DORA', 'GDPR', 'EU_AI_ACT', 'CRA', 'ISO_27001'] as const;
export type Framework = (typeof FRAMEWORKS)[number];

export const FRAMEWORK_LABELS: Record<Framework, string> = {
  NIS2: 'NIS2 (EU) 2022/2555',
  DORA: 'DORA (EU) 2022/2554',
  GDPR: 'GDPR (EU) 2016/679',
  EU_AI_ACT: 'EU AI Act (EU) 2024/1689',
  CRA: 'Cyber Resilience Act (EU) 2024/2847',
  ISO_27001: 'ISO/IEC 27001:2022 Annex A (reference only)',
};

export interface RuleReference {
  framework: Framework;
  clause: string;
  note?: string;
}

export interface RuleDefinition {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  weight: number;
  confidence: Confidence;
  needsHumanVerification: boolean;
  remediation: string;
  references: RuleReference[];
  tags?: string[];
}

export interface RuleSet {
  schemaVersion: 1;
  moduleId: string;
  moduleVersion: string;
  title: string;
  ruleVersion: string;
  rules: RuleDefinition[];
}

export interface Finding {
  id: string;
  auditId?: string;
  moduleId: string;
  ruleId: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  needsHumanVerification: boolean;
  automated: true;
  weight: number;
  message: string;
  asset: string;
  observedAt: string;
  source: string;
  evidenceIds: string[];
  details?: Record<string, unknown>;
  remediation: string;
  references: RuleReference[];
}

export interface FindingDraft {
  ruleId: string;
  message: string;
  asset?: string;
  source: string;
  evidenceIds?: string[];
  details?: Record<string, unknown>;
  confidence?: Confidence;
  needsHumanVerification?: boolean;
}

export interface EvidenceArtifactRef {
  hash: string;
  size: number;
  mediaType: string;
  name: string;
}

export interface EvidenceEntry {
  id: string;
  auditId: string;
  sequence: number;
  timestamp: string;
  module: string;
  ruleVersion: string;
  source: string;
  requestDigest: string;
  responseDigest: string;
  artifacts: EvidenceArtifactRef[];
  previousHash: string;
  entryHash: string;
}

export interface EvidenceRecordInput {
  source: string;
  request: unknown;
  response: unknown;
  artifacts?: Array<{ name: string; mediaType: string; content: string | Uint8Array }>;
}

export interface LedgerSeal {
  sealedAt: string;
  headHash: string;
  entryCount: number;
  ruleVersion: string;
  algorithm: 'sha256';
}

export interface ScoringConfig {
  schemaVersion: 1;
  version: string;
  startingScore: number;
  maxPenaltyPerRule: 'once';
  quickWinsCount: number;
  disclaimer: string;
  frameworkNotes: Partial<Record<Framework, string>>;
}

export interface ScoreModule {
  moduleId: string;
  score: number;
  penalty: number;
  findingCount: number;
}

export interface ScoreFramework {
  framework: Framework;
  label: string;
  score: number;
  penalty: number;
  mappedRuleCount: number;
  findingCount: number;
  ruleIds: string[];
  note: string;
}

export interface ScoreDriver {
  ruleId: string;
  title: string;
  severity: Severity;
  penalty: number;
  findingCount: number;
}

export interface QuickWin extends ScoreDriver {
  remediation: string;
}

export interface ScoreResult {
  overall: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  startingScore: number;
  scoringVersion: string;
  ruleVersion: string;
  modules: ScoreModule[];
  frameworks: ScoreFramework[];
  drivers: ScoreDriver[];
  quickWins: QuickWin[];
  disclaimer: string;
}

export interface AuditModule<TContext> {
  id: string;
  version: string;
  requiredInputs: string[];
  rules: RuleSet;
  run(context: TContext): Promise<Finding[]>;
}

export type AuditStatus = 'awaiting_verification' | 'queued' | 'running' | 'completed' | 'failed';
export type AuditBasis = 'owner' | 'authorised' | 'third_party_due_diligence';
export type OwnershipMethod = 'dns_txt' | 'well_known_file';
export type AuditProduct = 'audit' | 'mini';

export interface AuditDeclarations {
  confirmPassiveOnly: true;
  confirmNoLegalAdvice: true;
}

export interface AuditVerificationState {
  token?: string;
  tokenExpiresAt: string;
  challengeHost: string;
  challengeValue: string;
  fileUrl: string;
  method?: OwnershipMethod;
  verifiedAt?: string;
  proofHash?: string;
  attempts: number;
  lastAttemptAt?: string;
  lastError?: string;
}

export interface AdminOverride {
  reason: string;
  at: string;
  actor: 'admin';
}

export interface AuditRecord {
  id: string;
  domain: string;
  moduleIds: string[];
  basis: AuditBasis;
  status: AuditStatus;
  declarations: AuditDeclarations;
  verification: AuditVerificationState;
  override?: AdminOverride;
  ruleVersion: string;
  moduleVersion?: string;
  product?: AuditProduct;
  hygieneRuleVersion?: string;
  locale?: 'en' | 'tr';
  notifyEmail?: string;
  unlockedAt?: string;
  unlockedBy?: string;
  findings?: Finding[];
  score?: ScoreResult;
  seal?: LedgerSeal;
  createdAt: string;
  updatedAt: string;
  queuedAt?: string;
  startedAt?: string;
  completedAt?: string;
  failedAt?: string;
  failureReason?: string;
}

export interface OwnershipVerificationRecord {
  id: string;
  auditId: string;
  domain: string;
  method: OwnershipMethod;
  verifiedAt: string;
  proofHash: string;
  tokenHash: string;
  createdAt: string;
}

export interface AuditEvent {
  id: string;
  auditId: string;
  type: string;
  at: string;
  detail?: Record<string, unknown>;
}

export interface SuppressionRecord {
  domain: string;
  reason?: string;
  createdAt: string;
  source: 'opt_out_page' | 'abuse_report' | 'admin';
}

export type CreditPurchaseStatus = 'pending' | 'paid' | 'failed' | 'expired' | 'refunded';

export interface CreditPurchase {
  id: string;
  packId: string;
  credits: number;
  amountCents: number;
  currency: string;
  status: CreditPurchaseStatus;
  locale: 'en' | 'tr';
  withdrawalAcknowledgedAt: string;
  withdrawalVersion: string;
  stripeSessionId?: string;
  stripeCheckoutUrl?: string;
  stripePaymentIntentId?: string;
  stripeCustomerId?: string;
  invoiceId?: string;
  customerEmail?: string;
  accountId?: string;
  createdAt: string;
  updatedAt: string;
  paidAt?: string;
}

export interface CreditAccount {
  id: string;
  email: string;
  tokenHash: string;
  balance: number;
  createdAt: string;
  updatedAt: string;
}

export type CreditTransactionReason = 'purchase' | 'unlock' | 'refund' | 'grant' | 'restore';

export interface CreditTransaction {
  id: string;
  accountId: string;
  delta: number;
  reason: CreditTransactionReason;
  purchaseId?: string;
  auditId?: string;
  createdAt: string;
}

export interface StripeEventRecord {
  id: string;
  type: string;
  processedAt: string;
  purchaseId?: string;
  sessionId?: string;
}

export type NotificationKind = 'mini_ready' | 'audit_ready' | 'credits_purchased';
export type NotificationStatus = 'sent' | 'failed' | 'skipped';

export interface NotificationRecord {
  id: string;
  kind: NotificationKind;
  recipientEmail: string;
  locale: 'en' | 'tr';
  provider: 'resend' | 'memory' | 'disabled';
  status: NotificationStatus;
  auditId?: string;
  purchaseId?: string;
  providerMessageId?: string;
  errorCode?: string;
  createdAt: string;
  sentAt?: string;
}

export interface AuditUnlockRecord {
  id: string;
  auditId: string;
  accountId: string;
  tokenHash: string;
  creditsSpent: 1;
  transactionId: string;
  createdAt: string;
}

export type UnlockFailureReason =
  | 'AUDIT_NOT_FOUND'
  | 'NOT_MINI'
  | 'REPORT_NOT_READY'
  | 'ALREADY_UNLOCKED'
  | 'INSUFFICIENT_CREDITS'
  | 'ACCOUNT_NOT_FOUND';

export type UnlockResult =
  | { ok: true; audit: AuditRecord; account: CreditAccount; transaction: CreditTransaction; unlock: AuditUnlockRecord }
  | { ok: false; reason: UnlockFailureReason };
