import { randomUUID } from 'node:crypto';
import { createTranslator, resolveLocale } from '@vigil/i18n';
import { formatPrice, type LegalSource } from '@vigil/legal';
import type { AppConfig, AuditRecord, CreditPurchase, Logger, StripeEventRecord } from '@vigil/core';
import { ApiError } from '../lib/errors';
import { timingSafeCompare } from '../lib/security';
import type { AuditStore } from '../store/types';
import { createCreditToken, hashCreditToken, parseCreditToken } from './credit-token';
import type { EmailService } from './email';
import { extractStripeId, type StripeGateway, type StripeWebhookEvent } from './stripe-gateway';

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const PACK_COPY_KEYS: Record<string, string> = {
  single: 'billing.packSingle',
  pack5: 'billing.packPack5',
  pack10: 'billing.packPack10',
};

export interface BillingPackView {
  id: string;
  credits: number;
  amountCents: number;
  currency: string;
  priceLabel: string;
  name: string;
}

export interface BillingPacksResponse {
  currency: string;
  legalVersion: string;
  withdrawalVersion: string;
  packs: BillingPackView[];
}

export interface BillingServiceDeps {
  store: AuditStore;
  config: AppConfig;
  legalSource: LegalSource;
  gateway: StripeGateway;
  emailService?: EmailService;
  now?: () => Date;
  idGenerator?: () => string;
  logger?: Logger;
}

export interface CheckoutInput {
  packId: string;
  withdrawalAcknowledged: true;
  withdrawalVersion?: string;
  locale?: string | null;
}

export interface WebhookHandlingResult {
  received: true;
  duplicate?: boolean;
  ignored?: boolean;
  processed?: boolean;
}

function packName(source: LegalSource, packId: string, locale: string | null | undefined): string {
  const t = createTranslator(locale).t;
  const key = PACK_COPY_KEYS[packId];
  const pack = source.pricing.packs.find((item) => item.id === packId);
  if (key) return t(key);
  return t('billing.packTitle', { name: pack?.id ?? packId });
}

export class BillingService {
  private readonly store: AuditStore;
  private readonly config: AppConfig;
  private readonly legalSource: LegalSource;
  private readonly gateway: StripeGateway;
  private readonly emailService?: EmailService;
  private readonly now: () => Date;
  private readonly idGenerator: () => string;
  private readonly logger?: Logger;

  constructor(deps: BillingServiceDeps) {
    this.store = deps.store;
    this.config = deps.config;
    this.legalSource = deps.legalSource;
    this.gateway = deps.gateway;
    this.emailService = deps.emailService;
    this.now = deps.now ?? (() => new Date());
    this.idGenerator = deps.idGenerator ?? (() => randomUUID());
    this.logger = deps.logger;
  }

  get checkoutConfigured(): boolean {
    return this.gateway.configured;
  }

  listPacks(localeInput?: string | null): BillingPacksResponse {
    const locale = resolveLocale(localeInput);
    const { pricing, version } = this.legalSource;
    return {
      currency: pricing.currency,
      legalVersion: version,
      withdrawalVersion: pricing.withdrawalVersion,
      packs: pricing.packs.map((pack) => ({
        id: pack.id,
        credits: pack.credits,
        amountCents: pack.priceCents,
        currency: pricing.currency,
        priceLabel: formatPrice(pack.priceCents, pricing.currency, locale),
        name: packName(this.legalSource, pack.id, locale),
      })),
    };
  }

  async createCheckout(input: CheckoutInput): Promise<{ purchaseId: string; checkoutUrl: string }> {
    if (!this.gateway.configured) {
      throw new ApiError(503, 'BILLING_NOT_CONFIGURED', 'Payments are not configured in this environment.');
    }
    const { pricing } = this.legalSource;
    const pack = pricing.packs.find((item) => item.id === input.packId);
    if (!pack) throw new ApiError(400, 'UNKNOWN_PACK', 'The selected credit pack does not exist.');
    if (input.withdrawalAcknowledged !== true) {
      throw new ApiError(
        400,
        'WITHDRAWAL_ACK_REQUIRED',
        'You must acknowledge that the digital content starts immediately and that the withdrawal right is lost after unlocking or downloading.',
      );
    }
    if (input.withdrawalVersion && input.withdrawalVersion !== pricing.withdrawalVersion) {
      throw new ApiError(409, 'LEGAL_VERSION_CHANGED', 'The terms changed. Reload the page and confirm the current acknowledgement.');
    }

    const locale = resolveLocale(input.locale);
    const nowIso = this.now().toISOString();
    const purchaseId = this.idGenerator();
    let session: { id: string; url: string };
    try {
      session = await this.gateway.createCheckoutSession({
        purchaseId,
        packId: pack.id,
        packName: packName(this.legalSource, pack.id, locale),
        credits: pack.credits,
        amountCents: pack.priceCents,
        currency: pricing.currency,
        locale,
        withdrawalVersion: pricing.withdrawalVersion,
        successUrl: `${this.config.publicWebUrl}/billing/success?session_id={CHECKOUT_SESSION_ID}`,
        cancelUrl: `${this.config.publicWebUrl}/billing?canceled=1`,
        automaticTax: this.config.stripe.automaticTax,
        invoiceCreation: this.config.stripe.invoiceCreation,
      });
    } catch (error) {
      this.logger?.error({ errorName: error instanceof Error ? error.name : 'Error' }, 'Stripe Checkout session creation failed');
      throw new ApiError(502, 'BILLING_UNAVAILABLE', 'Checkout could not be started. Try again later.');
    }

    const purchase: CreditPurchase = {
      id: purchaseId,
      packId: pack.id,
      credits: pack.credits,
      amountCents: pack.priceCents,
      currency: pricing.currency,
      status: 'pending',
      locale,
      withdrawalAcknowledgedAt: nowIso,
      withdrawalVersion: pricing.withdrawalVersion,
      stripeSessionId: session.id,
      stripeCheckoutUrl: session.url,
      createdAt: nowIso,
      updatedAt: nowIso,
    };
    try {
      await this.store.createCreditPurchase(purchase);
    } catch (error) {
      this.logger?.error({ purchaseId, errorName: error instanceof Error ? error.name : 'Error' }, 'could not persist pending credit purchase');
      throw new ApiError(500, 'INTERNAL_ERROR', 'Checkout could not be saved. Try again later.');
    }
    this.logger?.info({ purchaseId, packId: pack.id, credits: pack.credits }, 'credit checkout session created');
    return { purchaseId, checkoutUrl: session.url };
  }

  async getPurchaseBySession(sessionId: string): Promise<Record<string, unknown>> {
    const purchase = await this.store.getCreditPurchaseBySession(sessionId);
    if (!purchase) throw new ApiError(404, 'PURCHASE_NOT_FOUND', 'Purchase not found.');
    const base: Record<string, unknown> = {
      status: purchase.status,
      packId: purchase.packId,
      credits: purchase.credits,
      amountCents: purchase.amountCents,
      currency: purchase.currency,
      locale: purchase.locale,
      legalVersion: this.legalSource.version,
    };
    if (purchase.status !== 'paid') return base;
    const account = purchase.accountId ? await this.store.getCreditAccountById(purchase.accountId) : null;
    if (!account) throw new ApiError(404, 'PURCHASE_NOT_FOUND', 'Purchase not found.');
    const creditToken = createCreditToken(account.id, this.config.signingSecret);
    if (!timingSafeCompare(hashCreditToken(creditToken), account.tokenHash)) {
      throw new ApiError(500, 'ACCOUNT_UNAVAILABLE', 'The credit account could not be opened. Contact support.');
    }
    return { ...base, creditsRemaining: account.balance, creditToken };
  }

  async handleWebhook(event: StripeWebhookEvent): Promise<WebhookHandlingResult> {
    if (!this.gateway.configured) {
      throw new ApiError(503, 'BILLING_NOT_CONFIGURED', 'Payments are not configured in this environment.');
    }
    const nowIso = this.now().toISOString();
    const existingEvent = await this.store.getStripeEvent(event.id);
    if (existingEvent) return { received: true, duplicate: true };

    const object = event.data.object ?? {};
    const sessionId = typeof object.id === 'string' ? object.id : undefined;
    const purchase = sessionId ? await this.store.getCreditPurchaseBySession(sessionId) : null;

    if (event.type === 'checkout.session.completed' || event.type === 'checkout.session.async_payment_succeeded') {
      if (!purchase) {
        await this.store.recordStripeEvent({ id: event.id, type: event.type, processedAt: nowIso, ...(sessionId ? { sessionId } : {}) });
        this.logger?.warn({ eventType: event.type }, 'Stripe webhook event has no matching purchase');
        return { received: true, ignored: true };
      }
      const paid = object.payment_status === 'paid' || event.type === 'checkout.session.async_payment_succeeded';
      if (!paid) {
        await this.store.recordStripeEvent({
          id: event.id,
          type: event.type,
          processedAt: nowIso,
          purchaseId: purchase.id,
          ...(sessionId ? { sessionId } : {}),
        });
        return { received: true, ignored: true };
      }
      return this.completePaidPurchase(event, purchase, object, nowIso);
    }

    if (event.type === 'checkout.session.async_payment_failed' || event.type === 'checkout.session.expired') {
      if (purchase && purchase.status === 'pending') {
        await this.store.updateCreditPurchase(purchase.id, {
          status: event.type === 'checkout.session.expired' ? 'expired' : 'failed',
          updatedAt: nowIso,
        });
      }
      const record: StripeEventRecord = {
        id: event.id,
        type: event.type,
        processedAt: nowIso,
        ...(purchase ? { purchaseId: purchase.id } : {}),
        ...(sessionId ? { sessionId } : {}),
      };
      await this.store.recordStripeEvent(record);
      return { received: true, processed: Boolean(purchase) };
    }

    await this.store.recordStripeEvent({
      id: event.id,
      type: event.type,
      processedAt: nowIso,
      ...(purchase ? { purchaseId: purchase.id } : {}),
      ...(sessionId ? { sessionId } : {}),
    });
    return { received: true, ignored: true };
  }

  private async completePaidPurchase(
    event: StripeWebhookEvent,
    purchase: CreditPurchase,
    object: Record<string, unknown>,
    nowIso: string,
  ): Promise<WebhookHandlingResult> {
    const customerDetails =
      typeof object.customer_details === 'object' && object.customer_details !== null
        ? (object.customer_details as Record<string, unknown>)
        : undefined;
    const rawEmail =
      (typeof customerDetails?.email === 'string' && customerDetails.email) ||
      (typeof object.customer_email === 'string' && object.customer_email) ||
      '';
    const email = rawEmail.trim().toLowerCase();
    if (!email || email.length > 254 || !EMAIL_PATTERN.test(email)) {
      throw new Error('Stripe Checkout session has no usable customer email');
    }

    const existingAccount = await this.store.getCreditAccountByEmail(email);
    const accountId = existingAccount?.id ?? this.idGenerator();
    const accountTokenHash = existingAccount?.tokenHash ?? hashCreditToken(createCreditToken(accountId, this.config.signingSecret));
    const sessionId = typeof object.id === 'string' ? object.id : purchase.stripeSessionId;
    const eventRecord: StripeEventRecord = {
      id: event.id,
      type: event.type,
      processedAt: nowIso,
      purchaseId: purchase.id,
      ...(sessionId ? { sessionId } : {}),
    };
    const result = await this.store.completePurchaseAndGrant({
      event: eventRecord,
      purchaseId: purchase.id,
      purchasePatch: {
        paidAt: nowIso,
        stripePaymentIntentId: extractStripeId(object.payment_intent),
        stripeCustomerId: extractStripeId(object.customer),
        invoiceId: extractStripeId(object.invoice),
      },
      accountId,
      accountEmail: email,
      accountTokenHash,
      transactionId: this.idGenerator(),
      now: nowIso,
    });
    if (!result.purchase) {
      this.logger?.warn({ eventType: event.type }, 'Stripe webhook event has no matching purchase');
      return { received: true, ignored: true };
    }
    if (!result.applied) return { received: true, duplicate: true };

    if (result.account && this.emailService) {
      try {
        const creditToken = createCreditToken(result.account.id, this.config.signingSecret);
        await this.emailService.sendCreditsPurchased({
          purchaseId: purchase.id,
          email,
          credits: purchase.credits,
          price: formatPrice(purchase.amountCents, purchase.currency, purchase.locale),
          remaining: result.account.balance,
          creditToken,
          locale: purchase.locale,
        });
      } catch (error) {
        this.logger?.warn({ purchaseId: purchase.id, errorName: error instanceof Error ? error.name : 'Error' }, 'credits purchase email could not be sent');
      }
    }
    this.logger?.info({ purchaseId: purchase.id, credits: purchase.credits }, 'credits granted from Stripe Checkout');
    return { received: true, processed: true };
  }

  async unlockMini(
    auditId: string,
    creditTokenInput: string,
  ): Promise<{ audit: AuditRecord; creditsRemaining: number; alreadyUnlocked: boolean }> {
    const parsed = parseCreditToken(creditTokenInput, this.config.signingSecret);
    if (!parsed) throw new ApiError(401, 'INVALID_CREDIT_TOKEN', 'The credit token is not valid.');
    const account = await this.store.getCreditAccountById(parsed.accountId);
    if (!account || !timingSafeCompare(hashCreditToken(creditTokenInput), account.tokenHash)) {
      throw new ApiError(401, 'INVALID_CREDIT_TOKEN', 'The credit token is not valid.');
    }
    const nowIso = this.now().toISOString();
    const result = await this.store.unlockAuditWithCredit({
      auditId,
      accountId: account.id,
      tokenHash: account.tokenHash,
      transactionId: this.idGenerator(),
      unlockId: this.idGenerator(),
      now: nowIso,
    });
    if (result.ok) {
      return { audit: result.audit, creditsRemaining: result.account.balance, alreadyUnlocked: false };
    }
    switch (result.reason) {
      case 'AUDIT_NOT_FOUND':
      case 'NOT_MINI':
        throw new ApiError(404, 'AUDIT_NOT_FOUND', 'Mini scan not found.');
      case 'REPORT_NOT_READY':
        throw new ApiError(409, 'REPORT_NOT_READY', 'The full report is available only after the mini scan is completed and sealed.');
      case 'ALREADY_UNLOCKED': {
        const audit = await this.store.getAudit(auditId);
        if (!audit) throw new ApiError(404, 'AUDIT_NOT_FOUND', 'Mini scan not found.');
        const fresh = await this.store.getCreditAccountById(account.id);
        return { audit, creditsRemaining: fresh?.balance ?? account.balance, alreadyUnlocked: true };
      }
      case 'INSUFFICIENT_CREDITS':
        throw new ApiError(402, 'NO_CREDITS', 'No credits remain on this credit token.', { required: 1, remaining: 0 });
      case 'ACCOUNT_NOT_FOUND':
      default:
        throw new ApiError(401, 'INVALID_CREDIT_TOKEN', 'The credit token is not valid.');
    }
  }
}
