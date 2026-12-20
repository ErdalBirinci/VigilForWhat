import { normalizeDomain, type AppConfig, type AuditRecord } from '@vigil/core';
import { SlidingWindowLimiter } from '@vigil/net-guard';
import { resolveLocale } from '@vigil/i18n';
import { ApiError } from '../lib/errors';
import type { AuditService, VerificationChallenge } from './audit-service';
import type { CaptchaChallenge, CaptchaInput, CaptchaService } from './captcha';

export interface MiniScanCreateInput {
  domain: string;
  basis: 'owner' | 'authorised';
  confirmations: { passiveOnly: true; noLegalAdvice: true };
  email?: string;
  locale?: string | null;
  captcha: CaptchaInput;
  clientIp: string;
}

export interface MiniScanServiceDeps {
  auditService: AuditService;
  captchaService: CaptchaService;
  config: AppConfig;
  now?: () => Date;
}

function rateLimitError(retryAfterSeconds: number, message: string): ApiError {
  const retry = Math.max(1, retryAfterSeconds);
  return new ApiError(429, 'RATE_LIMITED', message, { retryAfterSeconds: retry }, { 'retry-after': String(retry) });
}

export class MiniScanService {
  private readonly auditService: AuditService;
  private readonly captchaService: CaptchaService;
  private readonly now: () => Date;
  private readonly ipLimiter: SlidingWindowLimiter;
  private readonly targetLimiter: SlidingWindowLimiter;
  private readonly globalLimiter: SlidingWindowLimiter;

  constructor(deps: MiniScanServiceDeps) {
    this.auditService = deps.auditService;
    this.captchaService = deps.captchaService;
    this.now = deps.now ?? (() => new Date());
    const clock = () => this.now().getTime();
    this.ipLimiter = new SlidingWindowLimiter({
      limit: deps.config.limits.miniScansPerIpPerHour,
      windowMs: 60 * 60 * 1000,
      now: clock,
    });
    this.targetLimiter = new SlidingWindowLimiter({
      limit: deps.config.limits.miniScansPerTargetPerDay,
      windowMs: 24 * 60 * 60 * 1000,
      now: clock,
    });
    this.globalLimiter = new SlidingWindowLimiter({
      limit: deps.config.limits.miniScansPerDay,
      windowMs: 24 * 60 * 60 * 1000,
      now: clock,
    });
  }

  challenge(): CaptchaChallenge {
    return this.captchaService.challenge();
  }

  async create(input: MiniScanCreateInput): Promise<{ audit: AuditRecord; verification: VerificationChallenge }> {
    await this.captchaService.verify(input.captcha, { remoteIp: input.clientIp || undefined });

    const normalized = normalizeDomain(input.domain);
    if (!normalized.ok) throw new ApiError(400, normalized.code, normalized.message);
    const domain = normalized.domain;

    const ipCheck = this.ipLimiter.check(`mini-ip:${input.clientIp || 'unknown'}`);
    if (!ipCheck.allowed) {
      throw rateLimitError(ipCheck.retryAfterSeconds, 'Too many mini scan requests from this address. Try again later.');
    }
    const targetCheck = this.targetLimiter.check(`mini-target:${domain}`);
    if (!targetCheck.allowed) {
      throw rateLimitError(targetCheck.retryAfterSeconds, 'Too many mini scan requests for this domain today. Try again later.');
    }
    const globalCheck = this.globalLimiter.check('mini-global');
    if (!globalCheck.allowed) {
      throw rateLimitError(globalCheck.retryAfterSeconds, 'The daily mini scan quota is reached. Try again later.');
    }

    const notifyEmail = input.email?.trim().toLowerCase() || undefined;
    return this.auditService.createAudit({
      domain,
      basis: input.basis,
      confirmations: input.confirmations,
      product: 'mini',
      ...(notifyEmail ? { notifyEmail } : {}),
      locale: resolveLocale(input.locale),
      clientIp: input.clientIp,
    });
  }
}
