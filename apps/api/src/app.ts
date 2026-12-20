import { randomUUID } from 'node:crypto';
import cors from '@fastify/cors';
import formbody from '@fastify/formbody';
import Fastify, { type FastifyInstance, type FastifyRequest } from 'fastify';
import QRCode from 'qrcode';
import { resolveLocale, type ActiveLocale } from '@vigil/i18n';
import {
  LEGAL_PAGE_SLUGS,
  loadLegalSource,
  renderLegalIndex,
  renderLegalPage,
  type LegalPageSlug,
  type LegalSource,
} from '@vigil/legal';
import {
  createLogger,
  type AppConfig,
  type ArtifactStore,
  type AuditRecord,
  type Logger,
  type RuleSet,
  type Severity,
} from '@vigil/core';
import { createRealM1Providers, loadM1RuleSet } from '@vigil/m1-email-domain';
import { SlidingWindowLimiter } from '@vigil/net-guard';
import { ApiError, errorPayload } from './lib/errors';
import { firstHeader } from './lib/security';
import {
  checkoutSchema,
  createAuditSchema,
  miniScanSchema,
  optOutSchema,
  parseWithSchema,
  unlockMiniSchema,
  verifyOwnershipSchema,
} from './lib/validation';
import { AuditService, type OwnershipProviders } from './services/audit-service';
import { BillingService } from './services/billing-service';
import { CaptchaService, type CaptchaVerifier } from './services/captcha';
import { renderReportCsv } from './services/csv-report';
import { EmailService, type EmailSender } from './services/email';
import { MiniScanService } from './services/mini-scan-service';
import { renderOptOutPage } from './services/optout-page';
import { renderReportPdf } from './services/pdf-report';
import { renderReportHtml } from './services/report';
import { createStripeGateway, type StripeGateway } from './services/stripe-gateway';
import { verifyAudit } from './services/verify';
import type { JobQueue } from './queue/types';
import type { AuditStore } from './store/types';

export interface AppDependencies {
  config: AppConfig;
  store: AuditStore;
  artifactStore: ArtifactStore;
  queue: JobQueue;
  ruleSet?: RuleSet;
  createVerificationProviders?: () => OwnershipProviders;
  legalSource?: LegalSource;
  stripeGateway?: StripeGateway;
  emailService?: EmailService;
  emailSender?: EmailSender;
  captchaVerifier?: CaptchaVerifier;
  logger?: Logger;
  now?: () => Date;
  idGenerator?: () => string;
}

type RawBodyRequest = FastifyRequest & { rawBody?: string };

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SESSION_PATTERN = /^[A-Za-z0-9_-]{4,255}$/;
const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

function auditIdFrom(request: FastifyRequest): string {
  const { id } = (request.params ?? {}) as { id?: string };
  if (!id || !UUID_PATTERN.test(id)) throw new ApiError(404, 'AUDIT_NOT_FOUND', 'Audit not found.');
  return id;
}

function buildVerificationProviders(config: AppConfig): () => OwnershipProviders {
  return () => {
    const providers = createRealM1Providers(config);
    return {
      dns: { resolveTxt: (name: string) => providers.dns.resolveTxt(name) },
      http: { get: (url: string) => providers.http.get(url) },
    };
  };
}

function rawBodyOf(request: FastifyRequest): string {
  const raw = (request as RawBodyRequest).rawBody;
  return typeof raw === 'string' ? raw : '';
}

function matchLocale(value: string | null | undefined): ActiveLocale | undefined {
  if (!value) return undefined;
  const normalized = value.trim().toLowerCase();
  if (normalized === 'tr' || normalized.startsWith('tr-') || normalized.startsWith('tr_')) return 'tr';
  if (normalized === 'en' || normalized.startsWith('en-') || normalized.startsWith('en_')) return 'en';
  return undefined;
}

function cookieValue(header: string | undefined, name: string): string | undefined {
  if (!header) return undefined;
  for (const part of header.split(';')) {
    const separator = part.indexOf('=');
    if (separator < 0) continue;
    if (part.slice(0, separator).trim() === name) {
      const value = part.slice(separator + 1).trim();
      try {
        return decodeURIComponent(value);
      } catch {
        return value;
      }
    }
  }
  return undefined;
}

/** Locale order: explicit ?lang=, then the vfw_lang cookie, then the audit locale, then Accept-Language. */
function localeFromRequest(request: FastifyRequest, auditLocale?: string): ActiveLocale {
  const query = (request.query ?? {}) as Record<string, unknown>;
  const queryLocale = matchLocale(typeof query.lang === 'string' ? query.lang : undefined);
  if (queryLocale) return queryLocale;
  const cookieLocale = matchLocale(cookieValue(firstHeader(request.headers.cookie), 'vfw_lang'));
  if (cookieLocale) return cookieLocale;
  const auditMatched = matchLocale(auditLocale);
  if (auditMatched) return auditMatched;
  const acceptLanguage = firstHeader(request.headers['accept-language']);
  if (acceptLanguage) {
    for (const part of acceptLanguage.split(',')) {
      const matched = matchLocale(part.split(';')[0]);
      if (matched) return matched;
    }
  }
  return resolveLocale(undefined);
}

function redactAudit(audit: AuditRecord): AuditRecord {
  const { notifyEmail: _privateEmail, ...rest } = audit;
  return rest;
}

function publicAuditView(audit: AuditRecord): { audit: Record<string, unknown>; locked: boolean } {
  const redacted = redactAudit(audit) as unknown as Record<string, unknown>;
  if (audit.product !== 'mini') return { audit: redacted, locked: false };
  const unlocked = Boolean(audit.unlockedAt);
  if (unlocked) return { audit: { ...redacted, unlocked: true }, locked: false };
  if (audit.status === 'completed' && audit.score) {
    const topFindings = [...(audit.findings ?? [])]
      .sort(
        (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) || a.ruleId.localeCompare(b.ruleId),
      )
      .slice(0, 3)
      .map((finding) => ({
        ruleId: finding.ruleId,
        title: finding.title,
        severity: finding.severity,
        confidence: finding.confidence,
        needsHumanVerification: finding.needsHumanVerification,
        message: finding.message,
        asset: finding.asset,
        remediation: finding.remediation,
      }));
    return {
      locked: true,
      audit: {
        id: audit.id,
        domain: audit.domain,
        product: 'mini',
        status: audit.status,
        basis: audit.basis,
        createdAt: audit.createdAt,
        updatedAt: audit.updatedAt,
        ...(audit.completedAt ? { completedAt: audit.completedAt } : {}),
        score: { overall: audit.score.overall, grade: audit.score.grade },
        findingCount: audit.findings?.length ?? 0,
        findings: topFindings,
        locked: true,
        unlocked: false,
        unlockRequired: true,
        unlockCredits: 1,
      },
    };
  }
  return { audit: { ...redacted, locked: true, unlocked: false, unlockRequired: true, unlockCredits: 1 }, locked: true };
}

function assertMiniUnlocked(audit: AuditRecord): void {
  if (audit.product === 'mini' && !audit.unlockedAt) {
    throw new ApiError(402, 'PAYMENT_REQUIRED', 'The full mini scan report is locked. Unlock it with one credit.', {
      auditId: audit.id,
      locked: true,
      unlockCredits: 1,
    });
  }
}

export async function buildApp(deps: AppDependencies): Promise<FastifyInstance> {
  const { config, store, artifactStore, queue } = deps;
  const logger = deps.logger ?? createLogger({ service: 'vigilforwhat-api', level: config.logLevel });
  const now = deps.now ?? (() => new Date());
  const idGenerator = deps.idGenerator ?? (() => randomUUID());
  const ruleSet = deps.ruleSet ?? loadM1RuleSet();
  const legalSource = deps.legalSource ?? loadLegalSource();
  const emailService =
    deps.emailService ?? new EmailService({ store, config, ...(deps.emailSender ? { sender: deps.emailSender } : {}), now, idGenerator, logger });
  const stripeGateway = deps.stripeGateway ?? createStripeGateway(config);
  const captchaService = new CaptchaService({
    config,
    store,
    ...(deps.captchaVerifier ? { verifier: deps.captchaVerifier } : {}),
    now,
    idGenerator,
  });

  const app = Fastify({
    logger: false,
    trustProxy: config.trustProxy,
    bodyLimit: 64 * 1024,
  });

  await app.register(cors, {
    origin: (origin, callback) => {
      if (!origin || origin === config.webOrigin) callback(null, true);
      else callback(null, false);
    },
    methods: ['GET', 'POST', 'OPTIONS'],
    allowedHeaders: ['content-type', 'x-admin-override-token', 'x-admin-override-reason', 'stripe-signature'],
    maxAge: 600,
  });
  await app.register(formbody, { bodyLimit: 8192 });

  // Keep the raw JSON body so the Stripe webhook signature can be verified over the exact bytes.
  app.removeContentTypeParser('application/json');
  app.addContentTypeParser('application/json', { parseAs: 'string', bodyLimit: 64 * 1024 }, (request, body, done) => {
    const raw = typeof body === 'string' ? body : body.toString('utf8');
    (request as RawBodyRequest).rawBody = raw;
    if (!raw.trim()) {
      done(null, {});
      return;
    }
    try {
      done(null, JSON.parse(raw));
    } catch {
      if (request.url.startsWith('/api/billing/webhook')) {
        done(null, {});
        return;
      }
      const error = new Error('The JSON body could not be parsed.') as Error & { statusCode?: number; code?: string };
      error.statusCode = 400;
      error.code = 'INVALID_JSON';
      done(error);
    }
  });

  const service = new AuditService({
    store,
    artifactStore,
    config,
    queue,
    ruleVersion: ruleSet.ruleVersion,
    moduleVersion: ruleSet.moduleVersion,
    createVerificationProviders: deps.createVerificationProviders ?? buildVerificationProviders(config),
    now,
    idGenerator,
    logger,
  });
  const billingService = new BillingService({
    store,
    config,
    legalSource,
    gateway: stripeGateway,
    emailService,
    now,
    idGenerator,
    ...(logger ? { logger } : {}),
  });
  const miniScanService = new MiniScanService({
    auditService: service,
    captchaService,
    config,
    now,
  });

  const optOutLimiter = new SlidingWindowLimiter({ limit: 30, windowMs: 60 * 60 * 1000, now: () => now().getTime() });
  const unlockLimiter = new SlidingWindowLimiter({
    limit: config.limits.unlockAttemptsPerAuditPer10Min,
    windowMs: 10 * 60 * 1000,
    now: () => now().getTime(),
  });
  const checkoutLimiter = new SlidingWindowLimiter({
    limit: config.limits.checkoutsPerIpPerHour,
    windowMs: 60 * 60 * 1000,
    now: () => now().getTime(),
  });

  const rateLimitError = (retryAfterSeconds: number, message: string): ApiError => {
    const retry = Math.max(1, retryAfterSeconds);
    return new ApiError(429, 'RATE_LIMITED', message, { retryAfterSeconds: retry }, { 'retry-after': String(retry) });
  };

  const verifyUrlFor = (auditId: string): string => `${config.publicWebUrl}/verify?id=${encodeURIComponent(auditId)}`;
  const reportUrlFor = (auditId: string): string => `${config.publicWebUrl}/report/${encodeURIComponent(auditId)}`;

  app.addHook('onSend', async (_request, reply, payload) => {
    reply.header('x-content-type-options', 'nosniff');
    reply.header('referrer-policy', 'no-referrer');
    reply.header('x-frame-options', 'DENY');
    reply.header('permissions-policy', 'camera=(), microphone=(), geolocation=(), payment=()');
    reply.header('cache-control', 'no-store');
    const contentType = String(reply.getHeader('content-type') ?? '');
    if (contentType.includes('text/html')) {
      reply.header(
        'content-security-policy',
        "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
      );
    } else {
      reply.header('content-security-policy', "default-src 'none'; frame-ancestors 'none'; base-uri 'none'");
    }
    return payload;
  });

  app.addHook('onResponse', async (request, reply) => {
    const route = (request as { routeOptions?: { url?: string } }).routeOptions?.url ?? 'unmatched';
    logger.info(
      { method: request.method, route, statusCode: reply.statusCode, durationMs: Math.round(reply.elapsedTime) },
      'request completed',
    );
  });

  app.setNotFoundHandler((_request, reply) => {
    reply.code(404).send(errorPayload('NOT_FOUND', 'Route not found.'));
  });

  app.setErrorHandler((error, request, reply) => {
    if (error instanceof ApiError) {
      if (error.headers) {
        for (const [key, value] of Object.entries(error.headers)) reply.header(key, value);
      }
      reply.code(error.statusCode).send(errorPayload(error.code, error.message, error.details));
      return;
    }
    const errorLike = (typeof error === 'object' && error !== null ? error : {}) as { statusCode?: number; code?: string; name?: string };
    const statusCode = typeof errorLike.statusCode === 'number' ? errorLike.statusCode : 500;
    if (errorLike.code === 'FST_ERR_CTP_BODY_TOO_LARGE' || statusCode === 413) {
      reply.code(413).send(errorPayload('PAYLOAD_TOO_LARGE', 'The request body is too large.'));
      return;
    }
    if (errorLike.code === 'FST_ERR_CTP_INVALID_MEDIA_TYPE' || statusCode === 415) {
      reply.code(415).send(errorPayload('UNSUPPORTED_MEDIA_TYPE', 'The content type is not supported. Use application/json.'));
      return;
    }
    if (statusCode >= 400 && statusCode < 500) {
      reply.code(statusCode).send(errorPayload('INVALID_REQUEST', 'The request could not be parsed.'));
      return;
    }
    const route = (request as { routeOptions?: { url?: string } }).routeOptions?.url ?? 'unmatched';
    logger.error({ errorName: errorLike.name ?? 'Error', errorCode: errorLike.code, route, statusCode }, 'unhandled request error');
    reply.code(500).send(errorPayload('INTERNAL_ERROR', 'An unexpected error occurred.'));
  });

  app.addHook('onClose', async () => {
    await queue.close().catch(() => undefined);
    await store.close().catch(() => undefined);
  });

  app.get('/healthz', async () => ({ status: 'ok', service: 'vigilforwhat-api', time: now().toISOString() }));

  // ---- Legal pages ----
  const legalRoutes = async (request: FastifyRequest, reply: import('fastify').FastifyReply, slug?: string) => {
    const locale = localeFromRequest(request);
    const document = slug ? renderLegalPage(legalSource, slug as LegalPageSlug, locale) : renderLegalIndex(legalSource, locale);
    reply.type('text/html; charset=utf-8');
    return document.html;
  };
  app.get('/legal', async (request, reply) => legalRoutes(request, reply));
  app.get('/legal/:slug', async (request, reply) => {
    const { slug } = (request.params ?? {}) as { slug?: string };
    if (!slug || !LEGAL_PAGE_SLUGS.includes(slug as LegalPageSlug)) throw new ApiError(404, 'NOT_FOUND', 'Legal page not found.');
    return legalRoutes(request, reply, slug);
  });

  // ---- Audits (Phase 1 + shared routes) ----
  app.post('/api/audits', async (request, reply) => {
    const body = parseWithSchema(createAuditSchema, request.body);
    const result = await service.createAudit({
      domain: body.domain,
      basis: body.basis,
      confirmations: body.confirmations,
      ...(body.modules ? { modules: body.modules } : {}),
      adminOverrideToken: firstHeader(request.headers['x-admin-override-token']),
      adminOverrideReason: firstHeader(request.headers['x-admin-override-reason']),
      clientIp: request.ip,
    });
    reply.code(201);
    return { audit: result.audit, verification: result.verification };
  });

  app.get('/api/audits/:id', async (request) => {
    const audit = await store.getAudit(auditIdFrom(request));
    if (!audit) throw new ApiError(404, 'AUDIT_NOT_FOUND', 'Audit not found.');
    const view = publicAuditView(audit);
    return { audit: view.audit, locked: view.locked };
  });

  app.post('/api/audits/:id/verify', async (request) => {
    const auditId = auditIdFrom(request);
    const body = parseWithSchema(verifyOwnershipSchema, request.body);
    const audit = await service.verifyOwnership(auditId, body.method);
    return { audit: redactAudit(audit) };
  });

  app.post('/api/audits/:id/verification-token', async (request) => {
    const result = await service.regenerateVerificationToken(auditIdFrom(request));
    return { audit: redactAudit(result.audit), verification: result.verification };
  });

  app.get('/api/audits/:id/report.html', async (request, reply) => {
    const auditId = auditIdFrom(request);
    const audit = await store.getAudit(auditId);
    if (!audit) throw new ApiError(404, 'AUDIT_NOT_FOUND', 'Audit not found.');
    if (audit.status !== 'completed' || !audit.seal || !audit.score) {
      throw new ApiError(409, 'REPORT_NOT_READY', 'The report is available only after the audit is completed and sealed.', {
        auditStatus: audit.status,
      });
    }
    assertMiniUnlocked(audit);
    const entries = await store.getEvidence(auditId);
    const verifyUrl = verifyUrlFor(auditId);
    const qrDataUrl = await QRCode.toDataURL(verifyUrl, {
      errorCorrectionLevel: 'M',
      margin: 1,
      width: 240,
      color: { dark: '#0f172aff', light: '#ffffffff' },
    });
    const html = renderReportHtml(audit, entries, {
      verifyUrl,
      locale: localeFromRequest(request, audit.locale),
      qrDataUrl,
    });
    reply.type('text/html; charset=utf-8');
    return html;
  });

  app.get('/api/audits/:id/report.pdf', async (request, reply) => {
    const auditId = auditIdFrom(request);
    const audit = await store.getAudit(auditId);
    if (!audit) throw new ApiError(404, 'AUDIT_NOT_FOUND', 'Audit not found.');
    if (audit.status !== 'completed' || !audit.seal || !audit.score) {
      throw new ApiError(409, 'REPORT_NOT_READY', 'The report is available only after the audit is completed and sealed.', {
        auditStatus: audit.status,
      });
    }
    assertMiniUnlocked(audit);
    const entries = await store.getEvidence(auditId);
    const pdf = await renderReportPdf(audit, entries, {
      verifyUrl: verifyUrlFor(auditId),
      locale: localeFromRequest(request, audit.locale),
    });
    reply.header('content-disposition', `attachment; filename="vigilforwhat-${audit.domain}-${audit.id}.pdf"`);
    reply.type('application/pdf');
    return reply.send(Buffer.from(pdf));
  });

  app.get('/api/audits/:id/export.json', async (request, reply) => {
    const auditId = auditIdFrom(request);
    const audit = await store.getAudit(auditId);
    if (!audit) throw new ApiError(404, 'AUDIT_NOT_FOUND', 'Audit not found.');
    if (audit.status !== 'completed' || !audit.seal || !audit.score) {
      throw new ApiError(409, 'REPORT_NOT_READY', 'The export is available only after the audit is completed and sealed.', {
        auditStatus: audit.status,
      });
    }
    assertMiniUnlocked(audit);
    const entries = await store.getEvidence(auditId);
    const exportedAt = now().toISOString();
    const payload = {
      format: 'vigilforwhat.report.v1',
      exportedAt,
      locale: localeFromRequest(request, audit.locale),
      audit: redactAudit(audit),
      score: audit.score,
      findings: audit.findings ?? [],
      seal: audit.seal,
      evidence: entries,
      verification: verifyAudit(audit, entries, now()),
      verifyUrl: verifyUrlFor(auditId),
      reportUrl: reportUrlFor(auditId),
    };
    reply.header('content-disposition', `attachment; filename="vigilforwhat-${audit.domain}-${audit.id}.json"`);
    reply.type('application/json; charset=utf-8');
    return payload;
  });

  app.get('/api/audits/:id/export.csv', async (request, reply) => {
    const auditId = auditIdFrom(request);
    const audit = await store.getAudit(auditId);
    if (!audit) throw new ApiError(404, 'AUDIT_NOT_FOUND', 'Audit not found.');
    if (audit.status !== 'completed' || !audit.seal || !audit.score) {
      throw new ApiError(409, 'REPORT_NOT_READY', 'The export is available only after the audit is completed and sealed.', {
        auditStatus: audit.status,
      });
    }
    assertMiniUnlocked(audit);
    const csv = renderReportCsv(audit, { locale: localeFromRequest(request, audit.locale) });
    reply.header('content-disposition', `attachment; filename="vigilforwhat-${audit.domain}-${audit.id}.csv"`);
    reply.type('text/csv; charset=utf-8');
    return csv;
  });

  app.get('/api/verify/:auditId', async (request) => {
    const { auditId } = (request.params ?? {}) as { auditId?: string };
    if (!auditId || !UUID_PATTERN.test(auditId)) throw new ApiError(404, 'AUDIT_NOT_FOUND', 'Audit not found.');
    const audit = await store.getAudit(auditId);
    if (!audit) throw new ApiError(404, 'AUDIT_NOT_FOUND', 'Audit not found.');
    const entries = await store.getEvidence(auditId);
    return verifyAudit(audit, entries, now());
  });

  // ---- Mini scan ----
  app.get('/api/captcha/challenge', async () => miniScanService.challenge());

  app.post('/api/mini-scan', async (request, reply) => {
    const body = parseWithSchema(miniScanSchema, request.body);
    const locale = body.locale ?? localeFromRequest(request);
    const result = await miniScanService.create({
      domain: body.domain,
      basis: body.basis,
      confirmations: body.confirmations,
      ...(body.email ? { email: body.email } : {}),
      locale,
      captcha: body.captcha,
      clientIp: request.ip,
    });
    reply.code(201);
    return { audit: redactAudit(result.audit), verification: result.verification };
  });

  app.get('/api/mini-scan/:id', async (request) => {
    const audit = await store.getAudit(auditIdFrom(request));
    if (!audit || audit.product !== 'mini') throw new ApiError(404, 'AUDIT_NOT_FOUND', 'Mini scan not found.');
    const view = publicAuditView(audit);
    return { audit: view.audit, locked: view.locked };
  });

  app.post('/api/mini-scan/:id/unlock', async (request) => {
    const auditId = auditIdFrom(request);
    const rate = unlockLimiter.check(`unlock:${request.ip || 'unknown'}`);
    if (!rate.allowed) throw rateLimitError(rate.retryAfterSeconds, 'Too many unlock attempts. Try again later.');
    const body = parseWithSchema(unlockMiniSchema, request.body);
    const existing = await store.getAudit(auditId);
    if (!existing || existing.product !== 'mini') throw new ApiError(404, 'AUDIT_NOT_FOUND', 'Mini scan not found.');
    const result = await billingService.unlockMini(auditId, body.creditToken);
    return {
      audit: redactAudit(result.audit),
      creditsRemaining: result.creditsRemaining,
      alreadyUnlocked: result.alreadyUnlocked,
    };
  });

  // ---- Billing ----
  app.get('/api/billing/packs', async (request) => billingService.listPacks(localeFromRequest(request)));

  app.post('/api/billing/checkout', async (request, reply) => {
    const rate = checkoutLimiter.check(`checkout:${request.ip || 'unknown'}`);
    if (!rate.allowed) throw rateLimitError(rate.retryAfterSeconds, 'Too many checkout requests from this address. Try again later.');
    const body = parseWithSchema(checkoutSchema, request.body);
    const locale = body.locale ?? localeFromRequest(request);
    const result = await billingService.createCheckout({
      packId: body.packId,
      withdrawalAcknowledged: body.withdrawalAcknowledged,
      ...(body.withdrawalVersion ? { withdrawalVersion: body.withdrawalVersion } : {}),
      locale,
    });
    reply.code(201);
    return result;
  });

  app.get('/api/billing/purchases/:sessionId', async (request) => {
    const { sessionId } = (request.params ?? {}) as { sessionId?: string };
    if (!sessionId || !SESSION_PATTERN.test(sessionId)) throw new ApiError(404, 'PURCHASE_NOT_FOUND', 'Purchase not found.');
    return billingService.getPurchaseBySession(sessionId);
  });

  app.post('/api/billing/webhook', async (request) => {
    if (!stripeGateway.configured) {
      throw new ApiError(503, 'BILLING_NOT_CONFIGURED', 'Payments are not configured in this environment.');
    }
    const signature = firstHeader(request.headers['stripe-signature']);
    if (!signature) throw new ApiError(400, 'INVALID_SIGNATURE', 'The webhook signature is missing.');
    let event;
    try {
      event = stripeGateway.constructWebhookEvent(rawBodyOf(request), signature);
    } catch {
      throw new ApiError(400, 'INVALID_SIGNATURE', 'The webhook signature is invalid.');
    }
    return billingService.handleWebhook(event);
  });

  // ---- Opt-out ----
  app.get('/opt-out', async (_request, reply) => {
    reply.type('text/html; charset=utf-8');
    return renderOptOutPage({
      abuseEmail: config.abuseEmail,
      contactUrl: config.contactUrl,
      homeUrl: config.publicWebUrl,
    });
  });

  app.post('/api/opt-out', async (request, reply) => {
    const isForm = String(request.headers['content-type'] ?? '').includes('application/x-www-form-urlencoded');
    const rate = optOutLimiter.check(`opt-out:${request.ip || 'unknown'}`);
    if (!rate.allowed) {
      const error = new ApiError(429, 'RATE_LIMITED', 'Too many opt-out requests from this address. Try again later.', {
        retryAfterSeconds: rate.retryAfterSeconds,
      });
      if (isForm) {
        reply.code(429).type('text/html; charset=utf-8');
        return renderOptOutPage({
          abuseEmail: config.abuseEmail,
          contactUrl: config.contactUrl,
          homeUrl: config.publicWebUrl,
          error: error.message,
        });
      }
      throw error;
    }
    const rawBody = (request.body ?? {}) as Record<string, unknown>;
    const rawDomain = typeof rawBody.domain === 'string' ? rawBody.domain : '';
    const rawReason = typeof rawBody.reason === 'string' ? rawBody.reason : undefined;
    try {
      const body = parseWithSchema(optOutSchema, rawBody);
      const result = await service.optOut(body.domain, body.reason);
      if (isForm) {
        reply.type('text/html; charset=utf-8');
        return renderOptOutPage({
          abuseEmail: config.abuseEmail,
          contactUrl: config.contactUrl,
          homeUrl: config.publicWebUrl,
          domain: result.domain,
          success: true,
        });
      }
      return { ok: true, domain: result.domain };
    } catch (error) {
      if (isForm && error instanceof ApiError) {
        reply.code(error.statusCode).type('text/html; charset=utf-8');
        return renderOptOutPage({
          abuseEmail: config.abuseEmail,
          contactUrl: config.contactUrl,
          homeUrl: config.publicWebUrl,
          domain: rawDomain,
          reason: rawReason,
          error: error.message,
        });
      }
      throw error;
    }
  });

  return app;
}
