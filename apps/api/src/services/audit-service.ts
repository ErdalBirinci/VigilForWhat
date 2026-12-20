import { randomBytes } from 'node:crypto';
import {
  canonicalize,
  createEvidenceRecorder,
  evaluateBlocklist,
  getDefaultBlocklist,
  normalizeDomain,
  sha256Hex,
  type AdminOverride,
  type AppConfig,
  type ArtifactStore,
  type AuditBasis,
  type AuditProduct,
  type AuditRecord,
  type AuditVerificationState,
  type BlocklistConfig,
  type Logger,
  type OwnershipMethod,
} from '@vigil/core';
import type { M1DnsProvider, M1HttpProvider } from '@vigil/m1-email-domain';
import { SlidingWindowLimiter } from '@vigil/net-guard';
import { ApiError } from '../lib/errors';
import { timingSafeCompare } from '../lib/security';
import type { JobQueue } from '../queue/types';
import type { AuditStore } from '../store/types';

export interface OwnershipProviders {
  dns: Pick<M1DnsProvider, 'resolveTxt'>;
  http: Pick<M1HttpProvider, 'get'>;
}

export interface VerificationChallenge {
  challengeHost: string;
  recordType: 'TXT';
  recordValue: string;
  fileUrl: string;
  token: string;
  expiresAt: string;
}

export interface CreateAuditInput {
  domain: string;
  basis: AuditBasis;
  confirmations: { passiveOnly: true; noLegalAdvice: true };
  modules?: string[];
  product?: AuditProduct;
  notifyEmail?: string;
  locale?: 'en' | 'tr';
  adminOverrideToken?: string;
  adminOverrideReason?: string;
  clientIp: string;
}

export interface AuditServiceDeps {
  store: AuditStore;
  artifactStore: ArtifactStore;
  config: AppConfig;
  queue: JobQueue;
  ruleVersion: string;
  moduleVersion: string;
  createVerificationProviders: () => OwnershipProviders;
  blocklist?: BlocklistConfig;
  now?: () => Date;
  idGenerator?: () => string;
  logger?: Logger;
}

type ChallengeObservation =
  | {
      ok: true;
      source: string;
      request: Record<string, unknown>;
      response: Record<string, unknown>;
      proofHash: string;
      artifacts: Array<{ name: string; mediaType: string; content: string | Uint8Array }>;
    }
  | { ok: false; code: string; message: string };

const VERIFY_WINDOW_MS = 10 * 60 * 1000;

function rateLimitError(retryAfterSeconds: number, message: string): ApiError {
  const retry = Math.max(1, retryAfterSeconds);
  return new ApiError(429, 'RATE_LIMITED', message, { retryAfterSeconds: retry }, { 'retry-after': String(retry) });
}

export class AuditService {
  private readonly store: AuditStore;
  private readonly artifactStore: ArtifactStore;
  private readonly config: AppConfig;
  private readonly queue: JobQueue;
  private readonly ruleVersion: string;
  private readonly moduleVersion: string;
  private readonly createVerificationProviders: () => OwnershipProviders;
  private readonly blocklist: BlocklistConfig;
  private readonly now: () => Date;
  private readonly idGenerator: () => string;
  private readonly logger?: Logger;
  private readonly ipLimiter: SlidingWindowLimiter;
  private readonly targetLimiter: SlidingWindowLimiter;

  constructor(deps: AuditServiceDeps) {
    this.store = deps.store;
    this.artifactStore = deps.artifactStore;
    this.config = deps.config;
    this.queue = deps.queue;
    this.ruleVersion = deps.ruleVersion;
    this.moduleVersion = deps.moduleVersion;
    this.createVerificationProviders = deps.createVerificationProviders;
    this.blocklist = deps.blocklist ?? getDefaultBlocklist();
    this.now = deps.now ?? (() => new Date());
    this.idGenerator = deps.idGenerator ?? (() => crypto.randomUUID());
    this.logger = deps.logger;
    this.ipLimiter = new SlidingWindowLimiter({
      limit: this.config.limits.auditsPerIpPerHour,
      windowMs: 60 * 60 * 1000,
      now: () => this.now().getTime(),
    });
    this.targetLimiter = new SlidingWindowLimiter({
      limit: this.config.limits.auditsPerTargetPerHour,
      windowMs: 60 * 60 * 1000,
      now: () => this.now().getTime(),
    });
  }

  private newToken(): string {
    return `vfw_${randomBytes(24).toString('base64url')}`;
  }

  private challengeFrom(audit: AuditRecord): VerificationChallenge {
    const verification = audit.verification;
    return {
      challengeHost: verification.challengeHost,
      recordType: 'TXT',
      recordValue: verification.challengeValue,
      fileUrl: verification.fileUrl,
      token: verification.token ?? '',
      expiresAt: verification.tokenExpiresAt,
    };
  }

  private eventId(): string {
    return this.idGenerator();
  }

  async createAudit(input: CreateAuditInput): Promise<{ audit: AuditRecord; verification: VerificationChallenge }> {
    const product: AuditProduct = input.product ?? 'audit';
    if (product !== 'mini') {
      const ipCheck = this.ipLimiter.check(`ip:${input.clientIp || 'unknown'}`);
      if (!ipCheck.allowed) {
        throw rateLimitError(ipCheck.retryAfterSeconds, 'Too many audit requests from this address. Try again later.');
      }
    }

    const normalized = normalizeDomain(input.domain);
    if (!normalized.ok) throw new ApiError(400, normalized.code, normalized.message);
    const domain = normalized.domain;

    const modules = input.modules ?? ['M1'];
    if (modules.length === 0 || modules.some((moduleId) => moduleId !== 'M1')) {
      throw new ApiError(400, 'UNSUPPORTED_MODULE', 'Only module M1 is available.');
    }
    // Conservative Phase 1 reading of the authorisation rule: M1 is only for targets the buyer owns or is authorised to assess.
    if (input.basis === 'third_party_due_diligence') {
      throw new ApiError(
        403,
        'OWNERSHIP_REQUIRED',
        'Module M1 is limited to targets that you own or are authorised to assess. Choose owner or authorised and complete domain verification.',
      );
    }
    if (input.confirmations.passiveOnly !== true || input.confirmations.noLegalAdvice !== true) {
      throw new ApiError(400, 'DECLARATIONS_REQUIRED', 'You must confirm both declarations before an audit can start.');
    }

    if (await this.store.isSuppressed(domain)) {
      throw new ApiError(403, 'TARGET_OPTED_OUT', 'The owner of this domain has opted out of audits. This target cannot be audited.');
    }

    const now = this.now();
    const nowIso = now.toISOString();
    const decision = evaluateBlocklist(domain, this.blocklist);
    let override: AdminOverride | undefined;
    if (decision.blocked) {
      const category = decision.category ?? 'restricted';
      const providedToken = input.adminOverrideToken?.trim();
      if (!providedToken) {
        throw new ApiError(
          403,
          'TARGET_BLOCKED',
          `This target is in the sensitive-target blocklist (${category}). It cannot be audited without an explicit admin override.`,
          { category, policyVersion: decision.policyVersion },
        );
      }
      if (!this.config.adminOverrideToken || !timingSafeCompare(providedToken, this.config.adminOverrideToken)) {
        throw new ApiError(403, 'TARGET_BLOCKED', `This target is in the sensitive-target blocklist (${category}) and the admin override token is not valid.`, {
          category,
          policyVersion: decision.policyVersion,
        });
      }
      const reason = input.adminOverrideReason?.trim();
      if (!reason) {
        throw new ApiError(400, 'OVERRIDE_REASON_REQUIRED', 'An admin override requires a reason in the x-admin-override-reason header.');
      }
      override = { reason: reason.slice(0, 500), at: nowIso, actor: 'admin' };
    }

    if (product !== 'mini') {
      const targetCheck = this.targetLimiter.check(`target:${domain}`);
      if (!targetCheck.allowed) {
        throw rateLimitError(targetCheck.retryAfterSeconds, 'Too many audit requests for this domain. Try again later.');
      }
    }

    const id = this.idGenerator();
    const token = this.newToken();
    const challengeHost = `${this.config.verification.txtPrefix}.${domain}`;
    const challengeValue = `vigilforwhat-verification=${token}`;
    const fileUrl = `https://${domain}${this.config.verification.wellKnownPath}`;
    const tokenExpiresAt = new Date(now.getTime() + this.config.verification.tokenTtlHours * 3_600_000).toISOString();

    const verification: AuditVerificationState = {
      token,
      tokenExpiresAt,
      challengeHost,
      challengeValue,
      fileUrl,
      attempts: 0,
    };
    const audit: AuditRecord = {
      id,
      domain,
      moduleIds: modules,
      basis: input.basis,
      status: 'awaiting_verification',
      declarations: { confirmPassiveOnly: true, confirmNoLegalAdvice: true },
      verification,
      ...(override ? { override } : {}),
      ruleVersion: this.ruleVersion,
      moduleVersion: this.moduleVersion,
      ...(product === 'mini'
        ? {
            product: 'mini' as const,
            ...(input.notifyEmail ? { notifyEmail: input.notifyEmail.trim().toLowerCase().slice(0, 254) } : {}),
            ...(input.locale ? { locale: input.locale } : {}),
          }
        : {}),
      createdAt: nowIso,
      updatedAt: nowIso,
    };
    await this.store.createAudit(audit);
    await this.store.addEvent({
      id: this.eventId(),
      auditId: id,
      type: 'audit.created',
      at: nowIso,
      detail: {
        basis: input.basis,
        moduleIds: modules,
        product,
        ...(override ? { overrideApplied: true, overrideReason: override.reason } : {}),
      },
    });
    this.logger?.info({ auditId: id, moduleId: 'M1', overrideApplied: Boolean(override) }, 'audit created, awaiting ownership verification');
    return { audit, verification: this.challengeFrom(audit) };
  }

  async regenerateVerificationToken(auditId: string): Promise<{ audit: AuditRecord; verification: VerificationChallenge }> {
    const audit = await this.store.getAudit(auditId);
    if (!audit) throw new ApiError(404, 'AUDIT_NOT_FOUND', 'Audit not found.');
    if (audit.status !== 'awaiting_verification') {
      throw new ApiError(409, 'INVALID_STATE', 'A new verification token can only be requested while the audit is awaiting verification.');
    }
    const now = this.now();
    const nowIso = now.toISOString();
    const token = this.newToken();
    const verification: AuditVerificationState = {
      ...audit.verification,
      token,
      challengeValue: `vigilforwhat-verification=${token}`,
      tokenExpiresAt: new Date(now.getTime() + this.config.verification.tokenTtlHours * 3_600_000).toISOString(),
      attempts: 0,
      lastAttemptAt: undefined,
      lastError: undefined,
    };
    const updated = await this.store.updateAudit(auditId, { verification, updatedAt: nowIso });
    if (!updated) throw new ApiError(404, 'AUDIT_NOT_FOUND', 'Audit not found.');
    await this.store.addEvent({ id: this.eventId(), auditId, type: 'ownership.token_regenerated', at: nowIso });
    return { audit: updated, verification: this.challengeFrom(updated) };
  }

  private attemptsUsedInWindow(audit: AuditRecord, now: Date): { attempts: number; retryAfterSeconds: number } {
    const verification = audit.verification;
    const lastAttemptMs = verification.lastAttemptAt ? Date.parse(verification.lastAttemptAt) : Number.NaN;
    const withinWindow = Number.isFinite(lastAttemptMs) && now.getTime() - lastAttemptMs < VERIFY_WINDOW_MS;
    const attempts = withinWindow ? verification.attempts : 0;
    const retryAfterSeconds = withinWindow ? Math.max(1, Math.ceil((lastAttemptMs + VERIFY_WINDOW_MS - now.getTime()) / 1000)) : 0;
    return { attempts, retryAfterSeconds };
  }

  async verifyOwnership(auditId: string, method: OwnershipMethod): Promise<AuditRecord> {
    const audit = await this.store.getAudit(auditId);
    if (!audit) throw new ApiError(404, 'AUDIT_NOT_FOUND', 'Audit not found.');
    if (audit.status !== 'awaiting_verification') {
      if (audit.verification.verifiedAt) return audit; // Idempotent: already verified.
      throw new ApiError(409, 'INVALID_STATE', `The audit is in state "${audit.status}" and cannot be verified.`);
    }

    const now = this.now();
    const nowIso = now.toISOString();
    const verification = audit.verification;
    if (!verification.token || Date.parse(verification.tokenExpiresAt) <= now.getTime()) {
      throw new ApiError(410, 'VERIFICATION_TOKEN_EXPIRED', 'The verification token has expired. Request a new token and try again.');
    }

    const used = this.attemptsUsedInWindow(audit, now);
    if (used.attempts >= this.config.limits.verifyAttemptsPerAuditPer10Min) {
      throw rateLimitError(used.retryAfterSeconds, 'Too many verification attempts. Try again later.');
    }
    const attempts = used.attempts + 1;

    const providers = this.createVerificationProviders();
    const observation =
      method === 'dns_txt'
        ? await this.observeDnsChallenge(verification, providers)
        : await this.observeFileChallenge(verification, providers);

    if (!observation.ok) {
      await this.store.updateAudit(auditId, {
        verification: { ...verification, attempts, lastAttemptAt: nowIso, lastError: observation.message.slice(0, 200) },
        updatedAt: nowIso,
      });
      await this.store.addEvent({
        id: this.eventId(),
        auditId,
        type: 'ownership.verification_failed',
        at: nowIso,
        detail: { method, reason: observation.code },
      });
      throw new ApiError(422, 'VERIFICATION_FAILED', observation.message);
    }

    const priorEntries = await this.store.getEvidence(auditId);
    const recorder = createEvidenceRecorder({
      auditId,
      module: 'OWNERSHIP',
      ruleVersion: audit.ruleVersion,
      artifactStore: this.artifactStore,
      priorEntries,
      now: this.now,
      idGenerator: this.idGenerator,
    });
    const { entry } = await recorder.record({
      source: observation.source,
      request: observation.request,
      response: observation.response,
      artifacts: observation.artifacts,
    });
    await this.store.appendEvidence([entry]);

    const verifiedVerification: AuditVerificationState = {
      ...verification,
      token: undefined,
      challengeValue: '',
      method,
      verifiedAt: nowIso,
      proofHash: observation.proofHash,
      attempts,
      lastAttemptAt: nowIso,
      lastError: undefined,
    };
    const updated = await this.store.updateAudit(auditId, {
      verification: verifiedVerification,
      status: 'queued',
      queuedAt: nowIso,
      updatedAt: nowIso,
    });
    if (!updated) throw new ApiError(404, 'AUDIT_NOT_FOUND', 'Audit not found.');

    await this.store.recordOwnershipVerification({
      id: this.eventId(),
      auditId,
      domain: audit.domain,
      method,
      verifiedAt: nowIso,
      proofHash: observation.proofHash,
      tokenHash: sha256Hex(verification.token),
      createdAt: nowIso,
    });
    await this.store.addEvent({
      id: this.eventId(),
      auditId,
      type: 'ownership.verified',
      at: nowIso,
      detail: { method, proofHash: observation.proofHash, evidenceEntryId: entry.id },
    });
    await this.store.addEvent({ id: this.eventId(), auditId, type: 'audit.queued', at: nowIso });

    try {
      await this.queue.enqueue(auditId);
    } catch (error) {
      this.logger?.error({ auditId, errorName: error instanceof Error ? error.name : 'Error' }, 'failed to enqueue verified audit');
      await this.store.updateAudit(auditId, {
        status: 'failed',
        failedAt: nowIso,
        updatedAt: nowIso,
        failureReason: 'The audit could not be queued for processing.',
      });
      await this.store.addEvent({ id: this.eventId(), auditId, type: 'audit.failed', at: nowIso, detail: { reason: 'enqueue_failed' } });
      throw new ApiError(503, 'QUEUE_UNAVAILABLE', 'The audit was verified, but it could not be queued. Try again later.');
    }

    this.logger?.info({ auditId, method, moduleId: 'M1' }, 'ownership verified, audit queued');
    return updated;
  }

  private async observeDnsChallenge(verification: AuditVerificationState, providers: OwnershipProviders): Promise<ChallengeObservation> {
    if (!verification.token) return { ok: false, code: 'NO_TOKEN', message: 'The verification token is missing.' };
    const result = await providers.dns.resolveTxt(verification.challengeHost);
    if (!result.ok) {
      return { ok: false, code: 'DNS_UNAVAILABLE', message: 'The DNS TXT lookup could not be completed. Try again later.' };
    }
    const records = result.data.map((chunks) => chunks.join('').trim());
    const matchedRecords = records
      .filter((record) => record === verification.challengeValue || record === verification.token)
      .sort();
    const response = {
      challengeHost: verification.challengeHost,
      recordCount: records.length,
      matched: matchedRecords.length > 0,
      records,
    };
    if (matchedRecords.length === 0) {
      return {
        ok: false,
        code: 'DNS_RECORD_NOT_FOUND',
        message: `No TXT record with the verification value was found at ${verification.challengeHost}.`,
      };
    }
    const artifactContent = JSON.stringify({ name: verification.challengeHost, records }, null, 2);
    return {
      ok: true,
      source: 'ownership:dns_txt',
      request: { type: 'TXT', name: verification.challengeHost },
      response,
      proofHash: sha256Hex(canonicalize({ name: verification.challengeHost, matchedRecords })),
      artifacts: [{ name: 'dns-verification.json', mediaType: 'application/json', content: artifactContent }],
    };
  }

  private async observeFileChallenge(verification: AuditVerificationState, providers: OwnershipProviders): Promise<ChallengeObservation> {
    if (!verification.token) return { ok: false, code: 'NO_TOKEN', message: 'The verification token is missing.' };
    const result = await providers.http.get(verification.fileUrl);
    if (!result.ok) {
      return {
        ok: false,
        code: result.code === 'BLOCKED' ? 'UNSAFE_FETCH' : 'FETCH_UNAVAILABLE',
        message:
          result.code === 'BLOCKED'
            ? 'The verification file could not be fetched safely because the request was blocked by the SSRF guard.'
            : 'The verification file could not be fetched. Try again later.',
      };
    }
    const observation = result.data;
    const text = Buffer.from(observation.body).toString('utf8').trim();
    const matched = observation.status === 200 && (text === verification.token || text === verification.challengeValue);
    const bodySha256 = sha256Hex(observation.body);
    const response = {
      status: observation.status,
      finalUrl: observation.url,
      redirectChain: observation.redirectChain,
      headers: observation.headers,
      bodySha256,
      matched,
    };
    if (!matched) {
      return {
        ok: false,
        code: observation.status === 200 ? 'FILE_CONTENT_MISMATCH' : 'FILE_HTTP_ERROR',
        message:
          observation.status === 200
            ? `The file at ${verification.fileUrl} did not contain the verification value.`
            : `The verification file returned HTTP ${observation.status}.`,
      };
    }
    const summary = JSON.stringify({ request: { method: 'GET', url: verification.fileUrl }, response }, null, 2);
    return {
      ok: true,
      source: 'ownership:well_known_file',
      request: { method: 'GET', url: verification.fileUrl },
      response,
      proofHash: bodySha256,
      artifacts: [
        { name: 'verification-file.txt', mediaType: observation.headers['content-type'] ?? 'text/plain', content: observation.body },
        { name: 'observation.json', mediaType: 'application/json', content: summary },
      ],
    };
  }

  async optOut(domainInput: string, reason?: string): Promise<{ domain: string }> {
    const normalized = normalizeDomain(domainInput);
    if (!normalized.ok) throw new ApiError(400, normalized.code, normalized.message);
    const cleanReason = reason?.trim().slice(0, 500);
    await this.store.addSuppression({
      domain: normalized.domain,
      ...(cleanReason ? { reason: cleanReason } : {}),
      createdAt: this.now().toISOString(),
      source: 'opt_out_page',
    });
    return { domain: normalized.domain };
  }
}
