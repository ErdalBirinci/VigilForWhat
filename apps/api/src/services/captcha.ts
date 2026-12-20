import { randomInt, randomUUID } from 'node:crypto';
import { z } from 'zod';
import type { AppConfig } from '@vigil/core';
import { ApiError } from '../lib/errors';
import { timingSafeCompare } from '../lib/security';
import type { AuditStore } from '../store/types';
import { CAPTCHA_CHALLENGE_PREFIX, captchaKey, hmacBase64Url } from './credit-token';

export const CAPTCHA_TTL_MS = 10 * 60 * 1000;

export type CaptchaInput =
  | { provider: 'local'; challengeId: string; answer: string }
  | { provider: 'turnstile'; token: string };

export interface CaptchaChallenge {
  provider: 'local' | 'turnstile';
  question?: string;
  challengeId?: string;
  expiresAt?: string;
  siteKey?: string;
}

export interface CaptchaVerifier {
  verify(token: string, remoteIp?: string): Promise<{ ok: boolean; errorCode?: string }>;
}

const localChallengePayloadSchema = z
  .object({
    v: z.literal(1),
    id: z.string().min(8).max(128),
    a: z.number().int().min(1).max(20),
    b: z.number().int().min(1).max(20),
    exp: z.number().int().positive(),
  })
  .strict();

export class TurnstileVerifier implements CaptchaVerifier {
  constructor(
    private readonly secretKey: string,
    private readonly fetchImpl: typeof fetch = fetch,
    private readonly timeoutMs = 5000,
  ) {}

  async verify(token: string, remoteIp?: string): Promise<{ ok: boolean; errorCode?: string }> {
    const body = new URLSearchParams({ secret: this.secretKey, response: token });
    if (remoteIp) body.set('remoteip', remoteIp);
    try {
      const response = await this.fetchImpl('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body,
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      if (!response.ok) return { ok: false, errorCode: `TURNSTILE_HTTP_${response.status}` };
      const payload = (await response.json()) as { success?: unknown };
      return payload.success === true ? { ok: true } : { ok: false, errorCode: 'TURNSTILE_REJECTED' };
    } catch {
      return { ok: false, errorCode: 'TURNSTILE_UNAVAILABLE' };
    }
  }
}

export interface CaptchaServiceDeps {
  config: AppConfig;
  store: AuditStore;
  verifier?: CaptchaVerifier;
  now?: () => Date;
  idGenerator?: () => string;
  randomIntFn?: (min: number, max: number) => number;
}

export class CaptchaService {
  private readonly config: AppConfig;
  private readonly store: AuditStore;
  private readonly verifier?: CaptchaVerifier;
  private readonly now: () => Date;
  private readonly idGenerator: () => string;
  private readonly randomIntFn: (min: number, max: number) => number;

  constructor(deps: CaptchaServiceDeps) {
    this.config = deps.config;
    this.store = deps.store;
    this.now = deps.now ?? (() => new Date());
    this.idGenerator = deps.idGenerator ?? (() => randomUUID());
    this.randomIntFn = deps.randomIntFn ?? ((min, max) => randomInt(min, max));
    if (this.config.captcha.provider === 'turnstile' && this.config.captcha.turnstileSecretKey) {
      this.verifier = deps.verifier ?? new TurnstileVerifier(this.config.captcha.turnstileSecretKey);
    } else {
      this.verifier = deps.verifier;
    }
  }

  private ensureEnabled(): void {
    if (this.config.captcha.provider === 'disabled') {
      throw new ApiError(503, 'MINI_SCAN_DISABLED', 'The free mini scan is disabled because the CAPTCHA is not configured.');
    }
  }

  challenge(): CaptchaChallenge {
    this.ensureEnabled();
    if (this.config.captcha.provider === 'turnstile') {
      return { provider: 'turnstile', siteKey: this.config.captcha.turnstileSiteKey };
    }
    const a = this.randomIntFn(2, 10);
    const b = this.randomIntFn(2, 10);
    const expiresAtMs = this.now().getTime() + CAPTCHA_TTL_MS;
    const payload = localChallengePayloadSchema.parse({
      v: 1,
      id: this.idGenerator(),
      a,
      b,
      exp: expiresAtMs,
    });
    const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
    const unsigned = `${CAPTCHA_CHALLENGE_PREFIX}${encoded}`;
    const challengeId = `${unsigned}.${hmacBase64Url(captchaKey(this.config.signingSecret), unsigned)}`;
    return {
      provider: 'local',
      challengeId,
      question: `${a} + ${b}`,
      expiresAt: new Date(expiresAtMs).toISOString(),
    };
  }

  private parseLocalChallenge(challengeId: string): z.infer<typeof localChallengePayloadSchema> | null {
    if (typeof challengeId !== 'string' || challengeId.length > 600 || !challengeId.startsWith(CAPTCHA_CHALLENGE_PREFIX)) return null;
    const separator = challengeId.lastIndexOf('.');
    if (separator <= CAPTCHA_CHALLENGE_PREFIX.length) return null;
    const unsigned = challengeId.slice(0, separator);
    const signature = challengeId.slice(separator + 1);
    const expected = hmacBase64Url(captchaKey(this.config.signingSecret), unsigned);
    if (!/^[A-Za-z0-9_-]{20,100}$/.test(signature) || !timingSafeCompare(signature, expected)) return null;
    try {
      const parsed = localChallengePayloadSchema.safeParse(JSON.parse(Buffer.from(unsigned.slice(CAPTCHA_CHALLENGE_PREFIX.length), 'base64url').toString('utf8')));
      return parsed.success ? parsed.data : null;
    } catch {
      return null;
    }
  }

  private captchaFailed(): ApiError {
    return new ApiError(400, 'CAPTCHA_FAILED', 'The security check could not be verified. Try again.');
  }

  async verify(input: CaptchaInput, options: { remoteIp?: string } = {}): Promise<void> {
    this.ensureEnabled();
    const now = this.now();
    const nowIso = now.toISOString();

    if (this.config.captcha.provider === 'turnstile') {
      if (input.provider !== 'turnstile' || !input.token.trim()) throw this.captchaFailed();
      const verifier = this.verifier;
      if (!verifier) throw new ApiError(503, 'MINI_SCAN_DISABLED', 'The free mini scan is disabled because the CAPTCHA is not configured.');
      const result = await verifier.verify(input.token.trim(), options.remoteIp);
      if (!result.ok) {
        if (result.errorCode === 'TURNSTILE_UNAVAILABLE') {
          throw new ApiError(503, 'CAPTCHA_UNAVAILABLE', 'The security check is temporarily unavailable. Try again later.');
        }
        throw this.captchaFailed();
      }
      return;
    }

    if (input.provider !== 'local') throw this.captchaFailed();
    if (!/^\d{1,3}$/.test(input.answer.trim())) throw this.captchaFailed();
    const payload = this.parseLocalChallenge(input.challengeId);
    if (!payload) throw this.captchaFailed();
    if (payload.exp <= now.getTime()) throw this.captchaFailed();
    if (Number(input.answer.trim()) !== payload.a + payload.b) throw this.captchaFailed();
    const consumed = await this.store.consumeCaptchaChallenge(payload.id, new Date(payload.exp).toISOString(), nowIso);
    if (!consumed) throw this.captchaFailed();
  }
}
