import { describe, expect, it } from 'vitest';
import { PDFDocument } from 'pdf-lib';
import Stripe from 'stripe';
import type { FastifyInstance } from 'fastify';
import type { AuditRecord } from '@vigil/core';
import { createTranslator, formatDateTime } from '@vigil/i18n';
import { formatPrice, renderLegalIndex, renderLegalPage } from '@vigil/legal';
import { createHarness, DEFAULT_CONFIRMATIONS, createVerifiedQueuedAudit, waitForCompletion, type Harness } from './helpers';
import { loadBasicHygieneRuleSet, runBasicHygiene } from '../src/services/basic-hygiene';
import { renderReportCsv } from '../src/services/csv-report';
import { renderReportPdf } from '../src/services/pdf-report';
import { ResendEmailSender } from '../src/services/email';
import { TurnstileVerifier } from '../src/services/captcha';
import {
  StripeSdkGateway,
  type CheckoutSessionInput,
  type StripeGateway,
  type StripeWebhookEvent,
} from '../src/services/stripe-gateway';

const HOMEPAGE_OK = {
  'https://acme-corp.com/': {
    status: 200,
    headers: { 'content-type': 'text/html; charset=utf-8' },
    body: '<html><body>ok</body></html>',
  },
};

const MINI_ENV = {
  MINI_SCANS_PER_IP_PER_HOUR: '20',
  MINI_SCANS_PER_TARGET_PER_DAY: '5',
  MINI_SCANS_PER_DAY: '100',
  UNLOCK_ATTEMPTS_PER_10_MIN: '50',
  CHECKOUTS_PER_IP_PER_HOUR: '50',
};

class FakeStripeGateway implements StripeGateway {
  readonly configured = true;
  readonly sessions = new Map<string, CheckoutSessionInput>();
  private counter = 0;

  async createCheckoutSession(input: CheckoutSessionInput): Promise<{ id: string; url: string }> {
    this.counter += 1;
    const id = `cs_test_${this.counter}`;
    this.sessions.set(id, input);
    return { id, url: `https://checkout.stripe.test/${id}` };
  }

  constructWebhookEvent(rawBody: string, signature: string): StripeWebhookEvent {
    if (signature !== 'test-valid-signature') throw new Error('bad signature');
    return JSON.parse(rawBody) as StripeWebhookEvent;
  }
}

async function json(app: FastifyInstance, method: 'GET' | 'POST', url: string, body?: unknown, headers: Record<string, string> = {}) {
  return app.inject({
    method,
    url,
    headers: { ...(body !== undefined ? { 'content-type': 'application/json' } : {}), ...headers },
    ...(body !== undefined ? { payload: JSON.stringify(body) } : {}),
  });
}

async function localCaptcha(app: FastifyInstance): Promise<{ provider: 'local'; challengeId: string; answer: string }> {
  const response = await app.inject({ method: 'GET', url: '/api/captcha/challenge' });
  expect(response.statusCode).toBe(200);
  const payload = response.json() as { provider: string; challengeId: string; question: string };
  expect(payload.provider).toBe('local');
  const match = /^(\d+)\s*\+\s*(\d+)$/.exec(payload.question);
  expect(match).not.toBeNull();
  const answer = String(Number(match![1]) + Number(match![2]));
  return { provider: 'local', challengeId: payload.challengeId, answer };
}

async function postMini(harness: Harness, overrides: Record<string, unknown> = {}) {
  const captcha = (overrides.captcha as { provider: 'local'; challengeId: string; answer: string } | undefined) ?? (await localCaptcha(harness.app));
  const { captcha: _ignored, ...rest } = overrides;
  return harness.app.inject({
    method: 'POST',
    url: '/api/mini-scan',
    headers: { 'content-type': 'application/json' },
    payload: JSON.stringify({
      domain: 'acme-corp.com',
      basis: 'owner',
      confirmations: DEFAULT_CONFIRMATIONS,
      captcha,
      ...rest,
    }),
  });
}

async function verifyAndCompleteMini(harness: Harness, created: { audit: { id: string }; verification: { challengeHost: string; recordValue: string } }) {
  harness.verification.txtRecords.set(created.verification.challengeHost.toLowerCase(), [created.verification.recordValue]);
  const verified = await json(harness.app, 'POST', `/api/audits/${created.audit.id}/verify`, { method: 'dns_txt' });
  expect(verified.statusCode).toBe(200);
  await harness.queue.waitForIdle();
  return created.audit.id;
}

async function completeMini(harness: Harness, overrides: Record<string, unknown> = {}) {
  const created = await postMini(harness, overrides);
  expect(created.statusCode).toBe(201);
  const body = created.json();
  await verifyAndCompleteMini(harness, body);
  return { id: body.audit.id as string, createdBody: body };
}

function completedTestAudit(): AuditRecord {
  return {
    id: '11111111-1111-4111-8111-111111111111',
    domain: 'example.test',
    moduleIds: ['M1'],
    basis: 'owner',
    status: 'completed',
    declarations: { confirmPassiveOnly: true, confirmNoLegalAdvice: true },
    verification: {
      tokenExpiresAt: '2026-12-20T12:00:00.000Z',
      challengeHost: '_vigilforwhat.example.test',
      challengeValue: 'vigilforwhat-verification=test',
      fileUrl: 'https://example.test/.well-known/vigilforwhat-verification.txt',
      method: 'dns_txt',
      verifiedAt: '2026-12-20T10:05:00.000Z',
      attempts: 1,
    },
    ruleVersion: 'M1-2026.12.1',
    moduleVersion: '1.0.0',
    createdAt: '2026-12-20T10:00:00.000Z',
    updatedAt: '2026-12-20T10:06:00.000Z',
    completedAt: '2026-12-20T10:06:00.000Z',
    findings: [
      {
        id: 'finding-1',
        auditId: '11111111-1111-4111-8111-111111111111',
        moduleId: 'M1',
        ruleId: 'M1-SPF-MISSING',
        title: 'He said "hello"',
        severity: 'high',
        confidence: 'high',
        needsHumanVerification: false,
        automated: true,
        weight: 20,
        message: '=SUM(1,2)',
        asset: 'example.test',
        observedAt: '2026-12-20T10:05:30.000Z',
        source: 'dns:txt',
        evidenceIds: ['ev-1'],
        details: {},
        remediation: 'Add an SPF record.',
        references: [{ framework: 'ISO_27001', clause: 'A.5.14' }],
      },
    ],
    score: {
      overall: 80,
      grade: 'B',
      startingScore: 100,
      scoringVersion: 'score-2026.12.1',
      ruleVersion: 'M1-2026.12.1',
      modules: [{ moduleId: 'M1', score: 80, penalty: 20, findingCount: 1 }],
      drivers: [],
      quickWins: [],
      frameworks: [],
      disclaimer: 'Observations only.',
    },
    seal: {
      algorithm: 'sha256',
      headHash: 'a'.repeat(64),
      entryCount: 1,
      ruleVersion: 'M1-2026.12.1',
      sealedAt: '2026-12-20T10:06:00.000Z',
    },
  };
}

describe('Phase 2: mini scan, locking and ownership', () => {
  it('runs a mini scan with captcha protection, M1 score and informational basic hygiene', async () => {
    const harness = await createHarness({ env: MINI_ENV, http: HOMEPAGE_OK });
    const created = await postMini(harness, { email: 'Owner@Example.com', locale: 'tr' });
    expect(created.statusCode).toBe(201);
    const createdBody = created.json();
    expect(createdBody.audit.product).toBe('mini');
    expect(createdBody.audit.notifyEmail).toBeUndefined();
    expect(createdBody.verification.token).toBeTruthy();

    const id = await verifyAndCompleteMini(harness, createdBody);
    const raw = await harness.store.getAudit(id);
    expect(raw?.status).toBe('completed');
    expect(raw?.product).toBe('mini');
    expect(raw?.hygieneRuleVersion).toBe('M2-BASIC-2026.12.1');
    const hygiene = (raw?.findings ?? []).filter((finding) => finding.moduleId === 'M2_BASIC');
    expect(hygiene.map((finding) => finding.ruleId).sort()).toEqual([
      'M2-BASIC-CSP',
      'M2-BASIC-HSTS',
      'M2-BASIC-REFERRER',
      'M2-BASIC-XCTO',
    ]);
    expect(hygiene.every((finding) => finding.weight === 0)).toBe(true);
    expect((raw?.score?.drivers ?? []).every((driver) => driver.ruleId.startsWith('M1-'))).toBe(true);
    expect((raw?.findings ?? []).some((finding) => finding.moduleId === 'M1')).toBe(true);

    const lockedResponse = await harness.app.inject({ method: 'GET', url: `/api/mini-scan/${id}` });
    expect(lockedResponse.statusCode).toBe(200);
    const lockedBody = lockedResponse.json();
    expect(lockedBody.locked).toBe(true);
    expect(lockedBody.audit.locked).toBe(true);
    expect(lockedBody.audit.unlockRequired).toBe(true);
    expect(lockedBody.audit.unlockCredits).toBe(1);
    expect(lockedBody.audit.score).toEqual({ overall: raw!.score!.overall, grade: raw!.score!.grade });
    expect(lockedBody.audit.findings.length).toBeLessThanOrEqual(3);
    expect(lockedBody.audit.findingCount).toBe(raw!.findings!.length);
    expect(lockedBody.audit.seal).toBeUndefined();
    expect(lockedBody.audit.verification).toBeUndefined();
    expect(JSON.stringify(lockedBody)).not.toContain('owner@example.com');

    const auditAlias = await harness.app.inject({ method: 'GET', url: `/api/audits/${id}` });
    expect(auditAlias.statusCode).toBe(200);
    expect(auditAlias.json().locked).toBe(true);
    expect(JSON.stringify(auditAlias.json())).not.toContain('owner@example.com');

    for (const path of ['report.html', 'report.pdf', 'export.json', 'export.csv']) {
      const blocked = await harness.app.inject({ method: 'GET', url: `/api/audits/${id}/${path}` });
      expect(blocked.statusCode).toBe(402);
      expect(blocked.json().error.code).toBe('PAYMENT_REQUIRED');
    }

    const verify = await harness.app.inject({ method: 'GET', url: `/api/verify/${id}` });
    expect(verify.statusCode).toBe(200);
    expect(verify.json().valid).toBe(true);

    expect(harness.emailSender.sent).toHaveLength(1);
    const email = harness.emailSender.sent[0];
    expect(email.to).toBe('owner@example.com');
    expect(email.subject).toContain('acme-corp.com');
    const notifications = await harness.store.listNotifications();
    expect(notifications.some((record) => record.kind === 'mini_ready' && record.status === 'sent')).toBe(true);
  });

  it('requires captcha for the mini scan and rejects replay, wrong answers and expired challenges', async () => {
    const harness = await createHarness({ env: MINI_ENV, http: HOMEPAGE_OK });
    const captcha = await localCaptcha(harness.app);

    const wrong = await postMini(harness, { captcha: { ...captcha, answer: '999' } });
    expect(wrong.statusCode).toBe(400);
    expect(wrong.json().error.code).toBe('CAPTCHA_FAILED');

    const first = await postMini(harness, { captcha });
    expect(first.statusCode).toBe(201);

    const replay = await postMini(harness, { captcha });
    expect(replay.statusCode).toBe(400);
    expect(replay.json().error.code).toBe('CAPTCHA_FAILED');

    const fresh = await localCaptcha(harness.app);
    harness.clock.advance(11 * 60 * 1000);
    const expired = await postMini(harness, { domain: 'expired.example', captcha: fresh });
    expect(expired.statusCode).toBe(400);
    expect(expired.json().error.code).toBe('CAPTCHA_FAILED');
  });

  it('rejects third-party due diligence for mini scans and keeps ownership verification mandatory', async () => {
    const harness = await createHarness({ env: MINI_ENV, http: HOMEPAGE_OK });
    const thirdParty = await postMini(harness, { basis: 'third_party_due_diligence' });
    expect(thirdParty.statusCode).toBe(400);
    expect(thirdParty.json().error.code).toBe('VALIDATION_ERROR');

    const created = await postMini(harness);
    expect(created.statusCode).toBe(201);
    const id = created.json().audit.id as string;
    const early = await harness.app.inject({ method: 'GET', url: `/api/audits/${id}/report.html` });
    expect(early.statusCode).toBe(409);
    expect(early.json().error.code).toBe('REPORT_NOT_READY');
    await harness.queue.waitForIdle();
    const raw = await harness.store.getAudit(id);
    expect(raw?.status).toBe('awaiting_verification');
    expect(raw?.findings).toBeUndefined();
  });

  it('enforces mini scan IP, target and daily limits', async () => {
    const targetHarness = await createHarness({
      env: { ...MINI_ENV, MINI_SCANS_PER_TARGET_PER_DAY: '1' },
      http: HOMEPAGE_OK,
    });
    expect((await postMini(targetHarness)).statusCode).toBe(201);
    const targetBlocked = await postMini(targetHarness);
    expect(targetBlocked.statusCode).toBe(429);
    expect(targetBlocked.json().error.code).toBe('RATE_LIMITED');
    expect(targetBlocked.headers['retry-after']).toBeTruthy();

    const ipHarness = await createHarness({
      env: { ...MINI_ENV, MINI_SCANS_PER_IP_PER_HOUR: '1' },
      http: HOMEPAGE_OK,
    });
    expect((await postMini(ipHarness)).statusCode).toBe(201);
    const ipBlocked = await postMini(ipHarness, { domain: 'other-target.com' });
    expect(ipBlocked.statusCode).toBe(429);
    expect(ipBlocked.json().error.code).toBe('RATE_LIMITED');

    const dailyHarness = await createHarness({
      env: { ...MINI_ENV, MINI_SCANS_PER_DAY: '1' },
      http: HOMEPAGE_OK,
    });
    expect((await postMini(dailyHarness)).statusCode).toBe(201);
    const dailyBlocked = await postMini(dailyHarness, { domain: 'other-target.com' });
    expect(dailyBlocked.statusCode).toBe(429);
    expect(dailyBlocked.json().error.code).toBe('RATE_LIMITED');
  });

  it('disables the mini scan in production when Turnstile is not configured', async () => {
    const harness = await createHarness({
      env: { NODE_ENV: 'production', CREDIT_TOKEN_SECRET: 'test-production-signing-secret' },
    });
    const challenge = await harness.app.inject({ method: 'GET', url: '/api/captcha/challenge' });
    expect(challenge.statusCode).toBe(503);
    expect(challenge.json().error.code).toBe('MINI_SCAN_DISABLED');

    const attempt = await harness.app.inject({
      method: 'POST',
      url: '/api/mini-scan',
      headers: { 'content-type': 'application/json' },
      payload: JSON.stringify({
        domain: 'acme-corp.com',
        basis: 'owner',
        confirmations: DEFAULT_CONFIRMATIONS,
        captcha: { provider: 'local', challengeId: 'x'.repeat(40), answer: '4' },
      }),
    });
    expect(attempt.statusCode).toBe(503);
    expect(attempt.json().error.code).toBe('MINI_SCAN_DISABLED');
  });
});

describe('Phase 2: billing, webhook idempotency and credit unlock', () => {
  it('lists packs from the shared legal source and creates Stripe Checkout sessions', async () => {
    const gateway = new FakeStripeGateway();
    const harness = await createHarness({ env: MINI_ENV, http: HOMEPAGE_OK, stripeGateway: gateway });
    const packsResponse = await harness.app.inject({ method: 'GET', url: '/api/billing/packs?lang=tr' });
    expect(packsResponse.statusCode).toBe(200);
    const packsBody = packsResponse.json();
    expect(packsBody.legalVersion).toBe(harness.legalSource.version);
    expect(packsBody.withdrawalVersion).toBe(harness.legalSource.pricing.withdrawalVersion);
    expect(packsBody.packs).toHaveLength(3);
    for (const pack of harness.legalSource.pricing.packs) {
      const view = packsBody.packs.find((item: { id: string }) => item.id === pack.id);
      expect(view).toBeTruthy();
      expect(view.amountCents).toBe(pack.priceCents);
      expect(view.credits).toBe(pack.credits);
      expect(view.priceLabel).toBe(formatPrice(pack.priceCents, harness.legalSource.pricing.currency, 'tr'));
    }

    const noAck = await json(harness.app, 'POST', '/api/billing/checkout', {
      packId: 'single',
      withdrawalAcknowledged: false,
    });
    expect(noAck.statusCode).toBe(400);
    expect(noAck.json().error.code).toBe('VALIDATION_ERROR');

    const stale = await json(harness.app, 'POST', '/api/billing/checkout', {
      packId: 'single',
      withdrawalAcknowledged: true,
      withdrawalVersion: 'old-version',
    });
    expect(stale.statusCode).toBe(409);
    expect(stale.json().error.code).toBe('LEGAL_VERSION_CHANGED');

    const checkout = await json(harness.app, 'POST', '/api/billing/checkout', {
      packId: 'pack5',
      withdrawalAcknowledged: true,
      withdrawalVersion: harness.legalSource.pricing.withdrawalVersion,
      locale: 'tr',
    });
    expect(checkout.statusCode).toBe(201);
    const checkoutBody = checkout.json();
    expect(checkoutBody.checkoutUrl).toBe('https://checkout.stripe.test/cs_test_1');
    const session = gateway.sessions.get('cs_test_1');
    expect(session).toBeTruthy();
    const pack5 = harness.legalSource.pricing.packs.find((pack) => pack.id === 'pack5')!;
    expect(session!.credits).toBe(pack5.credits);
    expect(session!.amountCents).toBe(pack5.priceCents);
    expect(session!.currency).toBe(harness.legalSource.pricing.currency);
    expect(session!.withdrawalVersion).toBe(harness.legalSource.pricing.withdrawalVersion);
    expect(session!.successUrl).toContain('/billing/success?session_id={CHECKOUT_SESSION_ID}');
    expect(session!.cancelUrl).toContain('/billing?canceled=1');

    const pending = await harness.app.inject({ method: 'GET', url: '/api/billing/purchases/cs_test_1' });
    expect(pending.statusCode).toBe(200);
    expect(pending.json().status).toBe('pending');
    expect(pending.json().creditToken).toBeUndefined();
  });

  it('verifies webhook signatures, grants credits once, sends one email and unlocks a mini report', async () => {
    const gateway = new FakeStripeGateway();
    const harness = await createHarness({ env: MINI_ENV, http: HOMEPAGE_OK, stripeGateway: gateway });
    const { id } = await completeMini(harness, { email: 'owner@example.com', locale: 'tr' });
    expect(harness.emailSender.sent).toHaveLength(1);

    const checkout = await json(harness.app, 'POST', '/api/billing/checkout', {
      packId: 'single',
      withdrawalAcknowledged: true,
      withdrawalVersion: harness.legalSource.pricing.withdrawalVersion,
      locale: 'tr',
    });
    expect(checkout.statusCode).toBe(201);

    const webhookEvent = {
      id: 'evt_test_1',
      type: 'checkout.session.completed',
      data: {
        object: {
          id: 'cs_test_1',
          payment_status: 'paid',
          customer_details: { email: 'Buyer@Example.com' },
          payment_intent: 'pi_test_1',
          customer: 'cus_test_1',
          invoice: 'in_test_1',
        },
      },
    };
    const rawPayload = JSON.stringify(webhookEvent);

    const missingSignature = await harness.app.inject({
      method: 'POST',
      url: '/api/billing/webhook',
      headers: { 'content-type': 'application/json' },
      payload: rawPayload,
    });
    expect(missingSignature.statusCode).toBe(400);
    expect(missingSignature.json().error.code).toBe('INVALID_SIGNATURE');

    const badSignature = await harness.app.inject({
      method: 'POST',
      url: '/api/billing/webhook',
      headers: { 'content-type': 'application/json', 'stripe-signature': 'nope' },
      payload: rawPayload,
    });
    expect(badSignature.statusCode).toBe(400);
    expect(badSignature.json().error.code).toBe('INVALID_SIGNATURE');

    const delivered = await harness.app.inject({
      method: 'POST',
      url: '/api/billing/webhook',
      headers: { 'content-type': 'application/json', 'stripe-signature': 'test-valid-signature' },
      payload: rawPayload,
    });
    expect(delivered.statusCode).toBe(200);
    expect(delivered.json()).toMatchObject({ received: true, processed: true });

    const purchase = await harness.app.inject({ method: 'GET', url: '/api/billing/purchases/cs_test_1' });
    expect(purchase.statusCode).toBe(200);
    const purchaseBody = purchase.json();
    expect(purchaseBody.status).toBe('paid');
    expect(purchaseBody.creditsRemaining).toBe(1);
    expect(purchaseBody.creditToken).toMatch(/^vfwc_[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);

    expect(harness.emailSender.sent).toHaveLength(2);
    const creditEmail = harness.emailSender.sent[1];
    expect(creditEmail.to).toBe('buyer@example.com');
    expect(creditEmail.subject).toBe(createTranslator('tr').t('email.creditsPurchased.subject'));
    expect(creditEmail.text).toContain(purchaseBody.creditToken);
    const notifications = await harness.store.listNotifications();
    const creditNotification = notifications.find((record) => record.kind === 'credits_purchased');
    expect(creditNotification?.status).toBe('sent');
    expect(JSON.stringify(notifications)).not.toContain(purchaseBody.creditToken);

    const duplicate = await harness.app.inject({
      method: 'POST',
      url: '/api/billing/webhook',
      headers: { 'content-type': 'application/json', 'stripe-signature': 'test-valid-signature' },
      payload: rawPayload,
    });
    expect(duplicate.statusCode).toBe(200);
    expect(duplicate.json()).toMatchObject({ received: true, duplicate: true });
    expect(harness.emailSender.sent).toHaveLength(2);
    const afterDuplicate = await harness.app.inject({ method: 'GET', url: '/api/billing/purchases/cs_test_1' });
    expect(afterDuplicate.json().creditsRemaining).toBe(1);

    const lockedBefore = await harness.app.inject({ method: 'GET', url: `/api/mini-scan/${id}` });
    expect(lockedBefore.json().locked).toBe(true);

    const badToken = await json(harness.app, 'POST', `/api/mini-scan/${id}/unlock`, {
      creditToken: 'vfwc_aaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbbbbbb',
    });
    expect(badToken.statusCode).toBe(401);
    expect(badToken.json().error.code).toBe('INVALID_CREDIT_TOKEN');

    const unlocked = await json(harness.app, 'POST', `/api/mini-scan/${id}/unlock`, {
      creditToken: purchaseBody.creditToken,
    });
    expect(unlocked.statusCode).toBe(200);
    const unlockedBody = unlocked.json();
    expect(unlockedBody.creditsRemaining).toBe(0);
    expect(unlockedBody.alreadyUnlocked).toBe(false);
    expect(unlockedBody.audit.unlockedAt).toBeTruthy();
    expect(unlockedBody.audit.findings.some((finding: { ruleId: string }) => finding.ruleId.startsWith('M2-BASIC-'))).toBe(true);
    expect(unlockedBody.audit.seal).toBeTruthy();

    const again = await json(harness.app, 'POST', `/api/mini-scan/${id}/unlock`, {
      creditToken: purchaseBody.creditToken,
    });
    expect(again.statusCode).toBe(200);
    expect(again.json().alreadyUnlocked).toBe(true);
    expect(again.json().creditsRemaining).toBe(0);

    const secondScan = await completeMini(harness, { domain: 'second-target.com' });
    const noCredits = await json(harness.app, 'POST', `/api/mini-scan/${secondScan.id}/unlock`, {
      creditToken: purchaseBody.creditToken,
    });
    expect(noCredits.statusCode).toBe(402);
    expect(noCredits.json().error.code).toBe('NO_CREDITS');
  });

  it('returns BILLING_NOT_CONFIGURED for checkout and webhook when Stripe keys are absent', async () => {
    const harness = await createHarness({ env: MINI_ENV });
    const packs = await harness.app.inject({ method: 'GET', url: '/api/billing/packs' });
    expect(packs.statusCode).toBe(200);
    const checkout = await json(harness.app, 'POST', '/api/billing/checkout', {
      packId: 'single',
      withdrawalAcknowledged: true,
      withdrawalVersion: harness.legalSource.pricing.withdrawalVersion,
    });
    expect(checkout.statusCode).toBe(503);
    expect(checkout.json().error.code).toBe('BILLING_NOT_CONFIGURED');
    const webhook = await harness.app.inject({
      method: 'POST',
      url: '/api/billing/webhook',
      headers: { 'content-type': 'application/json', 'stripe-signature': 'sig' },
      payload: '{}',
    });
    expect(webhook.statusCode).toBe(503);
    expect(webhook.json().error.code).toBe('BILLING_NOT_CONFIGURED');
  });

  it('rate limits unlock attempts and checkout requests', async () => {
    const gateway = new FakeStripeGateway();
    const unlockHarness = await createHarness({
      env: { ...MINI_ENV, UNLOCK_ATTEMPTS_PER_10_MIN: '2' },
      http: HOMEPAGE_OK,
    });
    const { id } = await completeMini(unlockHarness);
    const body = { creditToken: 'vfwc_aaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbbbbbb' };
    expect((await json(unlockHarness.app, 'POST', `/api/mini-scan/${id}/unlock`, body)).statusCode).toBe(401);
    expect((await json(unlockHarness.app, 'POST', `/api/mini-scan/${id}/unlock`, body)).statusCode).toBe(401);
    const third = await json(unlockHarness.app, 'POST', `/api/mini-scan/${id}/unlock`, body);
    expect(third.statusCode).toBe(429);
    expect(third.json().error.code).toBe('RATE_LIMITED');
    expect(third.headers['retry-after']).toBeTruthy();

    const checkoutHarness = await createHarness({ env: { ...MINI_ENV, CHECKOUTS_PER_IP_PER_HOUR: '1' }, stripeGateway: gateway });
    const checkoutBody = {
      packId: 'single',
      withdrawalAcknowledged: true,
      withdrawalVersion: checkoutHarness.legalSource.pricing.withdrawalVersion,
    };
    expect((await json(checkoutHarness.app, 'POST', '/api/billing/checkout', checkoutBody)).statusCode).toBe(201);
    const blocked = await json(checkoutHarness.app, 'POST', '/api/billing/checkout', checkoutBody);
    expect(blocked.statusCode).toBe(429);
    expect(blocked.json().error.code).toBe('RATE_LIMITED');
  });
});

describe('Phase 2: localized reports, PDF, CSV and legal pages', () => {
  it('renders localized HTML reports with cookie, query and Accept-Language priority', async () => {
    const harness = await createHarness();
    const { id } = await createVerifiedQueuedAudit(harness.app, harness.verification);
    const audit = await waitForCompletion(harness, id);
    const enTitle = createTranslator('en').t('report.htmlTitle');
    const trTitle = createTranslator('tr').t('report.htmlTitle');

    const english = await harness.app.inject({ method: 'GET', url: `/api/audits/${id}/report.html` });
    expect(english.statusCode).toBe(200);
    expect(english.body).toContain(enTitle);
    expect(english.body).not.toContain('<script');
    expect(english.body).toContain('data:image/png;base64,');
    expect(english.body).toContain('ownership:dns_txt');

    const turkish = await harness.app.inject({ method: 'GET', url: `/api/audits/${id}/report.html?lang=tr` });
    expect(turkish.statusCode).toBe(200);
    expect(turkish.body).toContain(trTitle);
    expect(turkish.body).toContain('<html lang="tr">');
    expect(turkish.body).not.toContain('<script');

    const cookie = await harness.app.inject({
      method: 'GET',
      url: `/api/audits/${id}/report.html`,
      headers: { cookie: 'vfw_lang=tr' },
    });
    expect(cookie.body).toContain(trTitle);

    const accept = await harness.app.inject({
      method: 'GET',
      url: `/api/audits/${id}/report.html`,
      headers: { 'accept-language': 'tr-TR,tr;q=0.9,en;q=0.5' },
    });
    expect(accept.body).toContain(trTitle);

    const override = await harness.app.inject({
      method: 'GET',
      url: `/api/audits/${id}/report.html?lang=en`,
      headers: { cookie: 'vfw_lang=tr' },
    });
    expect(override.body).toContain(enTitle);

    const jsonExport = await harness.app.inject({ method: 'GET', url: `/api/audits/${id}/export.json?lang=tr` });
    expect(jsonExport.statusCode).toBe(200);
    expect(jsonExport.json().format).toBe('vigilforwhat.report.v1');
    expect(jsonExport.json().locale).toBe('tr');
    expect(jsonExport.json().audit.id).toBe(audit.id);
  });

  it('renders a deterministic PDF with embedded QR image and Turkish metadata', async () => {
    const harness = await createHarness();
    const { id } = await createVerifiedQueuedAudit(harness.app, harness.verification);
    const audit = await waitForCompletion(harness, id);

    const first = await harness.app.inject({ method: 'GET', url: `/api/audits/${id}/report.pdf?lang=tr` });
    expect(first.statusCode).toBe(200);
    expect(first.headers['content-type']).toContain('application/pdf');
    expect(first.headers['content-disposition']).toContain(`vigilforwhat-${audit.domain}-${id}.pdf`);
    const bytes = first.rawPayload;
    expect(bytes.subarray(0, 5).toString('latin1')).toBe('%PDF-');
    expect(bytes.toString('latin1')).toContain('/Subtype /Image');

    const second = await harness.app.inject({ method: 'GET', url: `/api/audits/${id}/report.pdf?lang=tr` });
    expect(second.statusCode).toBe(200);
    expect(second.rawPayload.equals(bytes)).toBe(true);

    const pdf = await PDFDocument.load(bytes, { updateMetadata: false });
    const title = createTranslator('tr').t('report.htmlTitle');
    expect(pdf.getPageCount()).toBeGreaterThan(0);
    expect(pdf.getTitle()).toContain(audit.domain);
    expect(pdf.getTitle()).toContain(title);
    expect(pdf.getProducer()).toBe('VigilForWhat');

    const english = await harness.app.inject({ method: 'GET', url: `/api/audits/${id}/report.pdf?lang=en` });
    expect(english.statusCode).toBe(200);
    const englishPdf = await PDFDocument.load(english.rawPayload, { updateMetadata: false });
    expect(englishPdf.getTitle()).toContain(createTranslator('en').t('report.htmlTitle'));
    expect(english.rawPayload.equals(bytes)).toBe(false);
  });

  it('renders localized CSV exports and guards spreadsheet formulas', async () => {
    const harness = await createHarness();
    const { id } = await createVerifiedQueuedAudit(harness.app, harness.verification);
    const audit = await waitForCompletion(harness, id);
    const trTitle = createTranslator('tr').t('report.htmlTitle');

    const csvResponse = await harness.app.inject({ method: 'GET', url: `/api/audits/${id}/export.csv?lang=tr` });
    expect(csvResponse.statusCode).toBe(200);
    expect(csvResponse.headers['content-type']).toContain('text/csv');
    expect(csvResponse.headers['content-disposition']).toContain('.csv');
    const lines = csvResponse.body.trim().split(/\r?\n/);
    expect(lines).toHaveLength((audit.findings?.length ?? 0) + 1);
    expect(lines[0]).toContain(createTranslator('tr').t('report.csvHeaderSeverity'));
    expect(lines[0]).toContain(createTranslator('tr').t('report.csvHeaderRuleId'));
    expect(csvResponse.body).toContain('M1-');
    expect(trTitle).not.toBe('');

    const tricky = completedTestAudit();
    const csv = renderReportCsv(tricky, { locale: 'en' });
    expect(csv).toContain(`"'=SUM(1,2)"`);
    expect(csv).toContain(`"He said ""hello"""`);
    expect(csv).toContain(formatDateTime('2026-12-20T10:05:30.000Z', 'en'));
    expect(csv).toContain('ISO_27001 A.5.14');
  });

  it('serves legal pages from the shared source in both languages with strict headers', async () => {
    const harness = await createHarness();
    const indexTr = await harness.app.inject({ method: 'GET', url: '/legal?lang=tr' });
    expect(indexTr.statusCode).toBe(200);
    expect(indexTr.headers['content-type']).toContain('text/html');
    expect(indexTr.headers['content-security-policy']).toContain("default-src 'none'");
    expect(indexTr.headers['x-content-type-options']).toBe('nosniff');
    expect(indexTr.headers['cache-control']).toBe('no-store');
    expect(indexTr.body).toBe(renderLegalIndex(harness.legalSource, 'tr').html);

    const privacyEn = await harness.app.inject({ method: 'GET', url: '/legal/privacy?lang=en' });
    expect(privacyEn.statusCode).toBe(200);
    expect(privacyEn.body).toBe(renderLegalPage(harness.legalSource, 'privacy', 'en').html);
    expect(privacyEn.body).toContain('data-vfw-cookie="vfw_lang"');

    const termsCookie = await harness.app.inject({
      method: 'GET',
      url: '/legal/terms',
      headers: { cookie: 'vfw_lang=tr' },
    });
    expect(termsCookie.statusCode).toBe(200);
    expect(termsCookie.body).toBe(renderLegalPage(harness.legalSource, 'terms', 'tr').html);
    for (const pack of harness.legalSource.pricing.packs) {
      expect(termsCookie.body).toContain(formatPrice(pack.priceCents, harness.legalSource.pricing.currency, 'tr'));
    }

    const missing = await harness.app.inject({ method: 'GET', url: '/legal/not-a-page' });
    expect(missing.statusCode).toBe(404);
    expect(missing.json().error.code).toBe('NOT_FOUND');
  });
});

describe('Phase 2: service units (offline adapters and rules)', () => {
  it('evaluates basic hygiene from one homepage GET with weight zero', async () => {
    const ruleSet = loadBasicHygieneRuleSet();
    expect(ruleSet.moduleId).toBe('M2_BASIC');
    expect(ruleSet.rules).toHaveLength(5);

    const evidenceInputs: unknown[] = [];
    let counter = 0;
    const base = {
      auditId: 'audit-1',
      domain: 'example.test',
      now: () => '2026-12-20T10:00:00.000Z',
      idGenerator: () => `id-${++counter}`,
      recordEvidence: async (input: unknown) => {
        evidenceInputs.push(input);
        return 'ev-1';
      },
    };

    const clean = await runBasicHygiene({
      ...base,
      http: {
        async get(url: string) {
          return {
            ok: true as const,
            data: {
              status: 200,
              headers: {
                'strict-transport-security': 'max-age=63072000; includeSubDomains',
                'content-security-policy': "default-src 'none'",
                'x-content-type-options': 'nosniff',
                'referrer-policy': 'no-referrer',
              },
              body: new Uint8Array([1, 2, 3]),
              url,
              redirectChain: [url],
              truncated: false,
              elapsedMs: 12,
            },
          };
        },
      },
    });
    expect(clean).toHaveLength(0);
    expect(evidenceInputs).toHaveLength(1);

    const weak = await runBasicHygiene({
      ...base,
      http: {
        async get(url: string) {
          return {
            ok: true as const,
            data: {
              status: 200,
              headers: { 'x-content-type-options': 'sniff' },
              body: new Uint8Array([1]),
              url,
              redirectChain: [url],
              truncated: false,
              elapsedMs: 12,
            },
          };
        },
      },
    });
    expect(weak.map((finding) => finding.ruleId).sort()).toEqual([
      'M2-BASIC-CSP',
      'M2-BASIC-HSTS',
      'M2-BASIC-REFERRER',
      'M2-BASIC-XCTO',
    ]);
    expect(weak.every((finding) => finding.moduleId === 'M2_BASIC' && finding.weight === 0 && finding.automated)).toBe(true);

    const down = await runBasicHygiene({
      ...base,
      http: {
        async get() {
          return { ok: false as const, code: 'UNAVAILABLE' as const, message: 'offline' };
        },
      },
    });
    expect(down.map((finding) => finding.ruleId)).toEqual(['M2-BASIC-SOURCE-UNAVAILABLE']);
    expect(down[0].severity).toBe('info');
  });

  it('verifies Turnstile tokens offline and maps provider failures', async () => {
    const calls: Array<{ url: string; init?: RequestInit }> = [];
    const fakeFetch = (async (url: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: String(url), init });
      return new Response(JSON.stringify({ success: true }), { status: 200, headers: { 'content-type': 'application/json' } });
    }) as typeof fetch;
    const verifier = new TurnstileVerifier('turnstile-secret', fakeFetch, 1000);
    expect(await verifier.verify('token-1', '203.0.113.5')).toEqual({ ok: true });
    expect(calls[0].url).toBe('https://challenges.cloudflare.com/turnstile/v0/siteverify');
    expect(String(calls[0].init?.body)).toContain('secret=turnstile-secret');
    expect(String(calls[0].init?.body)).toContain('response=token-1');
    expect(String(calls[0].init?.body)).toContain('remoteip=203.0.113.5');

    const rejected = new TurnstileVerifier('turnstile-secret', (async () =>
      new Response(JSON.stringify({ success: false }), { status: 200 })) as typeof fetch);
    expect(await rejected.verify('bad')).toEqual({ ok: false, errorCode: 'TURNSTILE_REJECTED' });

    const unavailable = new TurnstileVerifier('turnstile-secret', (async () => {
      throw new Error('network down');
    }) as typeof fetch);
    expect(await unavailable.verify('token')).toEqual({ ok: false, errorCode: 'TURNSTILE_UNAVAILABLE' });
  });

  it('sends Resend email through the REST adapter and retries once on 5xx', async () => {
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const fakeFetch = (async (url: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: String(url), init: init ?? {} });
      if (calls.length === 1) return new Response('server error', { status: 502 });
      return new Response(JSON.stringify({ id: 'msg_test_1' }), { status: 200, headers: { 'content-type': 'application/json' } });
    }) as typeof fetch;
    const sender = new ResendEmailSender('test-api-key', 'VigilForWhat <no-reply@vigil.test>', fakeFetch, 1000);
    const result = await sender.send({ to: 'user@example.test', subject: 'Ready', html: '<p>Ready</p>', text: 'Ready' });
    expect(result).toEqual({ ok: true, provider: 'resend', messageId: 'msg_test_1' });
    expect(calls).toHaveLength(2);
    expect(calls[0].url).toBe('https://api.resend.com/emails');
    expect((calls[0].init.headers as Record<string, string>).authorization).toBe('Bearer test-api-key');
    const payload = JSON.parse(String(calls[0].init.body)) as { from: string; to: string[]; subject: string };
    expect(payload.from).toBe('VigilForWhat <no-reply@vigil.test>');
    expect(payload.to).toEqual(['user@example.test']);
    expect(payload.subject).toBe('Ready');

    const rejected = new ResendEmailSender('test-api-key', 'from@example.test', (async () =>
      new Response('bad request', { status: 400 })) as typeof fetch, 1000);
    expect(await rejected.send({ to: 'user@example.test', subject: 'x', html: 'x', text: 'x' })).toEqual({
      ok: false,
      provider: 'resend',
      errorCode: 'HTTP_400',
    });
  });

  it('constructs and verifies Stripe webhook events with the official SDK offline', () => {
    const webhookSecret = 'whsec_test_secret';
    const gateway = new StripeSdkGateway('test-fake-stripe-key', webhookSecret);
    expect(gateway.configured).toBe(true);
    const payload = JSON.stringify({
      id: 'evt_sdk_1',
      object: 'event',
      type: 'checkout.session.completed',
      data: { object: { id: 'cs_sdk_1', payment_status: 'paid' } },
    });
    const header = Stripe.webhooks.generateTestHeaderString({ payload, secret: webhookSecret });
    const event = gateway.constructWebhookEvent(payload, header);
    expect(event.id).toBe('evt_sdk_1');
    expect(event.type).toBe('checkout.session.completed');
    expect(event.data.object.id).toBe('cs_sdk_1');
    expect(() => gateway.constructWebhookEvent(payload, 'invalid-signature')).toThrow();
    expect(() => gateway.constructWebhookEvent(`${payload} `, header)).toThrow();
  });

  it('uses a fixed verification URL when rendering PDF reports directly', async () => {
    const harness = await createHarness();
    const audit = completedTestAudit();
    const entries = await harness.store.getEvidence(audit.id);
    const first = await renderReportPdf(audit, entries, { verifyUrl: 'https://verify.vigil.test/verify?id=11111111-1111-4111-8111-111111111111', locale: 'en' });
    const second = await renderReportPdf(audit, entries, { verifyUrl: 'https://verify.vigil.test/verify?id=11111111-1111-4111-8111-111111111111', locale: 'en' });
    expect(Buffer.from(first).equals(Buffer.from(second))).toBe(true);
    const other = await renderReportPdf(audit, entries, { verifyUrl: 'https://verify.vigil.test/verify?id=other', locale: 'en' });
    expect(Buffer.from(first).equals(Buffer.from(other))).toBe(false);
    const doc = await PDFDocument.load(first);
    const text = createTranslator('en').t('report.htmlTitle');
    expect(doc.getTitle()).toContain(text);
    expect(createTranslator('tr').t('report.htmlTitle')).not.toBe(text);
  });
});
