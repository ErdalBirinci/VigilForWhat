export type AuditStatus = 'awaiting_verification' | 'queued' | 'running' | 'completed' | 'failed';
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type OwnershipMethod = 'dns_txt' | 'well_known_file';

export interface FindingView {
  id?: string;
  ruleId: string;
  title: string;
  severity: Severity;
  confidence: string;
  needsHumanVerification: boolean;
  message: string;
  asset: string;
  remediation: string;
}

export interface VerificationState {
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

export interface ScoreView {
  overall: number;
  grade: string;
  scoringVersion?: string;
  drivers?: Array<{ ruleId: string; title: string; penalty: number; findingCount: number }>;
}

export interface SealView {
  headHash: string;
  entryCount: number;
  ruleVersion: string;
  sealedAt: string;
  algorithm?: string;
}

export interface MiniView {
  id: string;
  domain: string;
  product?: string;
  status: AuditStatus;
  basis?: string;
  verification?: VerificationState;
  ruleVersion?: string;
  moduleVersion?: string;
  hygieneRuleVersion?: string;
  findings?: FindingView[];
  findingCount?: number;
  score?: ScoreView;
  seal?: SealView;
  failureReason?: string;
  createdAt?: string;
  completedAt?: string;
  unlockedAt?: string;
  unlocked?: boolean;
  locked?: boolean;
  unlockRequired?: boolean;
  unlockCredits?: number;
}

export interface AuditView {
  id: string;
  domain: string;
  status: AuditStatus;
  basis: string;
  verification: VerificationState;
  ruleVersion: string;
  moduleVersion?: string;
  findings?: FindingView[];
  score?: ScoreView;
  seal?: SealView;
  failureReason?: string;
  createdAt: string;
  completedAt?: string;
}

export interface VerificationChallenge {
  challengeHost: string;
  recordType: 'TXT';
  recordValue: string;
  fileUrl: string;
  token: string;
  expiresAt: string;
}

export interface ApiErrorBody {
  error?: {
    code?: string;
    message?: string;
    details?: unknown;
  };
}

export interface VerifyResult {
  auditId: string;
  domain: string;
  sealed: boolean;
  valid: boolean;
  algorithm: string;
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
