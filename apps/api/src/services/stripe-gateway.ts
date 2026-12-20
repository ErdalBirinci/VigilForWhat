import Stripe from 'stripe';
import type { AppConfig } from '@vigil/core';

export interface StripeWebhookEvent {
  id: string;
  type: string;
  data: { object: Record<string, unknown> };
}

export interface CheckoutSessionInput {
  purchaseId: string;
  packId: string;
  packName: string;
  credits: number;
  amountCents: number;
  currency: string;
  locale: 'en' | 'tr';
  withdrawalVersion: string;
  successUrl: string;
  cancelUrl: string;
  automaticTax: boolean;
  invoiceCreation: boolean;
}

export interface StripeGateway {
  readonly configured: boolean;
  createCheckoutSession(input: CheckoutSessionInput): Promise<{ id: string; url: string }>;
  constructWebhookEvent(rawBody: string, signature: string): StripeWebhookEvent;
}

export class DisabledStripeGateway implements StripeGateway {
  readonly configured = false;

  async createCheckoutSession(): Promise<{ id: string; url: string }> {
    throw new Error('Stripe is not configured');
  }

  constructWebhookEvent(): StripeWebhookEvent {
    throw new Error('Stripe is not configured');
  }
}

function optionalId(value: unknown): string | undefined {
  if (typeof value === 'string' && value.trim()) return value;
  if (typeof value === 'object' && value !== null) {
    const id = (value as { id?: unknown }).id;
    if (typeof id === 'string' && id.trim()) return id;
  }
  return undefined;
}

export function mapStripeEvent(event: { id: string; type: string; data: { object: unknown } }): StripeWebhookEvent {
  return {
    id: event.id,
    type: event.type,
    data: { object: (event.data.object ?? {}) as Record<string, unknown> },
  };
}

export class StripeSdkGateway implements StripeGateway {
  readonly configured = true;
  private readonly stripe: Stripe;

  constructor(
    secretKey: string,
    private readonly webhookSecret: string,
  ) {
    this.stripe = new Stripe(secretKey);
  }

  async createCheckoutSession(input: CheckoutSessionInput): Promise<{ id: string; url: string }> {
    const params: Stripe.Checkout.SessionCreateParams = {
      mode: 'payment',
      success_url: input.successUrl,
      cancel_url: input.cancelUrl,
      client_reference_id: input.purchaseId,
      customer_creation: 'always',
      line_items: [
        {
          quantity: 1,
          price_data: {
            currency: input.currency.toLowerCase(),
            unit_amount: input.amountCents,
            product_data: { name: input.packName },
          },
        },
      ],
      metadata: {
        purchaseId: input.purchaseId,
        packId: input.packId,
        credits: String(input.credits),
        withdrawalVersion: input.withdrawalVersion,
      },
      automatic_tax: { enabled: input.automaticTax },
      invoice_creation: { enabled: input.invoiceCreation },
    };
    if (input.locale === 'tr' || input.locale === 'en') params.locale = input.locale;
    const session = await this.stripe.checkout.sessions.create(params);
    if (!session.url) throw new Error('Stripe Checkout did not return a URL');
    return { id: session.id, url: session.url };
  }

  constructWebhookEvent(rawBody: string, signature: string): StripeWebhookEvent {
    const event = this.stripe.webhooks.constructEvent(rawBody, signature, this.webhookSecret);
    return mapStripeEvent(event);
  }
}

export { optionalId as extractStripeId };

export function createStripeGateway(config: AppConfig): StripeGateway {
  if (config.stripe.secretKey && config.stripe.webhookSecret) {
    return new StripeSdkGateway(config.stripe.secretKey, config.stripe.webhookSecret);
  }
  return new DisabledStripeGateway();
}
