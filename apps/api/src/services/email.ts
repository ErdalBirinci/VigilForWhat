import { randomUUID } from 'node:crypto';
import { createTranslator, resolveLocale, type ActiveLocale } from '@vigil/i18n';
import type { AppConfig, AuditRecord, Logger, NotificationKind, NotificationRecord, NotificationStatus } from '@vigil/core';
import { escapeHtml } from '../lib/security';
import type { AuditStore } from '../store/types';

export interface EmailMessage {
  to: string;
  subject: string;
  html: string;
  text: string;
}

export interface EmailSendResult {
  ok: boolean;
  provider: 'resend' | 'memory' | 'disabled';
  messageId?: string;
  errorCode?: string;
}

export interface EmailSender {
  readonly provider: 'resend' | 'memory' | 'disabled';
  send(message: EmailMessage): Promise<EmailSendResult>;
}

export class MemoryEmailSender implements EmailSender {
  readonly provider = 'memory' as const;
  readonly sent: EmailMessage[] = [];
  private counter = 0;

  async send(message: EmailMessage): Promise<EmailSendResult> {
    this.sent.push(message);
    this.counter += 1;
    return { ok: true, provider: 'memory', messageId: `memory-${this.counter}` };
  }
}

export class DisabledEmailSender implements EmailSender {
  readonly provider = 'disabled' as const;

  async send(_message: EmailMessage): Promise<EmailSendResult> {
    return { ok: false, provider: 'disabled', errorCode: 'EMAIL_NOT_CONFIGURED' };
  }
}

export class ResendEmailSender implements EmailSender {
  readonly provider = 'resend' as const;

  constructor(
    private readonly apiKey: string,
    private readonly from: string,
    private readonly fetchImpl: typeof fetch = fetch,
    private readonly timeoutMs = 8000,
  ) {}

  async send(message: EmailMessage): Promise<EmailSendResult> {
    const body = JSON.stringify({
      from: this.from,
      to: [message.to],
      subject: message.subject,
      html: message.html,
      text: message.text,
    });
    for (let attempt = 0; attempt < 2; attempt += 1) {
      try {
        const response = await this.fetchImpl('https://api.resend.com/emails', {
          method: 'POST',
          headers: {
            authorization: `Bearer ${this.apiKey}`,
            'content-type': 'application/json',
          },
          body,
          signal: AbortSignal.timeout(this.timeoutMs),
        });
        if (response.ok) {
          let messageId: string | undefined;
          try {
            const payload = (await response.json()) as { id?: unknown };
            if (typeof payload.id === 'string') messageId = payload.id;
          } catch {
            // The message was accepted even if the response body was not JSON.
          }
          return { ok: true, provider: 'resend', ...(messageId ? { messageId } : {}) };
        }
        if (response.status >= 500 && attempt === 0) continue;
        return { ok: false, provider: 'resend', errorCode: `HTTP_${response.status}` };
      } catch {
        if (attempt === 0) continue;
        return { ok: false, provider: 'resend', errorCode: 'NETWORK_ERROR' };
      }
    }
    return { ok: false, provider: 'resend', errorCode: 'NETWORK_ERROR' };
  }
}

export function createEmailSender(config: AppConfig): EmailSender {
  if (config.email.resendApiKey) return new ResendEmailSender(config.email.resendApiKey, config.email.from);
  if (config.nodeEnv === 'production') return new DisabledEmailSender();
  return new MemoryEmailSender();
}

const EMAIL_CSS = `
body{margin:0;padding:24px;background:#f6f7fb;color:#0f172a;font-family:"Segoe UI",system-ui,-apple-system,Arial,sans-serif;line-height:1.6}
.wrap{max-width:560px;margin:0 auto;background:#fff;border:1px solid #e2e8f0;border-radius:18px;padding:28px}
.brand{font-weight:800;color:#3730a3;letter-spacing:-.02em;margin-bottom:18px}
h1{font-size:1.45rem;line-height:1.2;margin:0 0 12px;letter-spacing:-.02em}
p{margin:10px 0;color:#334155}
.cta{display:inline-block;margin:16px 0;background:#4f46e5;color:#fff;text-decoration:none;font-weight:700;border-radius:12px;padding:11px 18px}
code{display:inline-block;background:#eef2ff;border:1px solid #c7d2fe;border-radius:8px;padding:8px 10px;font-family:ui-monospace,Consolas,monospace;font-size:.88rem;word-break:break-all;color:#1e1b4b}
.footer{margin-top:22px;padding-top:14px;border-top:1px solid #e2e8f0;font-size:.82rem;color:#64748b}
`;

function renderEmailHtml(locale: ActiveLocale, content: { heading: string; body: string; extraHtml?: string; ctaLabel: string; ctaUrl: string; footer: string; signature: string }): string {
  return `<!doctype html>
<html lang="${locale}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(content.heading)}</title>
<style>${EMAIL_CSS}</style>
</head>
<body>
<div class="wrap">
<p class="brand">VigilForWhat</p>
<h1>${escapeHtml(content.heading)}</h1>
<p>${escapeHtml(content.body)}</p>
${content.extraHtml ?? ''}
<p><a class="cta" href="${escapeHtml(content.ctaUrl)}">${escapeHtml(content.ctaLabel)}</a></p>
<p class="footer">${escapeHtml(content.footer)}</p>
<p class="footer">${escapeHtml(content.signature)}</p>
</div>
</body>
</html>`;
}

function plainText(lines: Array<string | undefined>): string {
  return lines.filter((line): line is string => Boolean(line && line.trim())).join('\n\n');
}

export interface EmailServiceDeps {
  store: AuditStore;
  config: AppConfig;
  sender?: EmailSender;
  now?: () => Date;
  idGenerator?: () => string;
  logger?: Logger;
}

export interface CreditsPurchasedEmailInput {
  purchaseId: string;
  email: string;
  credits: number;
  price: string;
  remaining: number;
  creditToken: string;
  locale?: string | null;
}

export class EmailService {
  private readonly store: AuditStore;
  private readonly config: AppConfig;
  private readonly sender: EmailSender;
  private readonly now: () => Date;
  private readonly idGenerator: () => string;
  private readonly logger?: Logger;

  constructor(deps: EmailServiceDeps) {
    this.store = deps.store;
    this.config = deps.config;
    this.sender = deps.sender ?? createEmailSender(this.config);
    this.now = deps.now ?? (() => new Date());
    this.idGenerator = deps.idGenerator ?? (() => randomUUID());
    this.logger = deps.logger;
  }

  private async deliver(input: {
    kind: NotificationKind;
    to: string;
    locale: ActiveLocale;
    subject: string;
    text: string;
    html: string;
    auditId?: string;
    purchaseId?: string;
  }): Promise<NotificationRecord> {
    const createdAt = this.now().toISOString();
    let result: EmailSendResult;
    try {
      result = await this.sender.send({ to: input.to, subject: input.subject, html: input.html, text: input.text });
    } catch {
      result = { ok: false, provider: this.sender.provider, errorCode: 'SENDER_ERROR' };
    }
    let status: NotificationStatus = result.ok ? 'sent' : result.provider === 'disabled' ? 'skipped' : 'failed';
    if (!result.ok && result.errorCode === 'EMAIL_NOT_CONFIGURED') status = 'skipped';
    const record: NotificationRecord = {
      id: this.idGenerator(),
      kind: input.kind,
      recipientEmail: input.to,
      locale: input.locale,
      provider: result.provider,
      status,
      createdAt,
      ...(input.auditId ? { auditId: input.auditId } : {}),
      ...(input.purchaseId ? { purchaseId: input.purchaseId } : {}),
      ...(result.messageId ? { providerMessageId: result.messageId } : {}),
      ...(result.errorCode ? { errorCode: result.errorCode } : {}),
      ...(result.ok ? { sentAt: createdAt } : {}),
    };
    try {
      await this.store.addNotification(record);
    } catch (error) {
      this.logger?.error({ notificationId: record.id, kind: record.kind, errorName: error instanceof Error ? error.name : 'Error' }, 'could not persist email notification');
    }
    if (!result.ok) {
      this.logger?.warn({ notificationId: record.id, kind: record.kind, provider: result.provider, errorCode: result.errorCode }, 'email notification was not sent');
    }
    return record;
  }

  async auditCompleted(audit: AuditRecord): Promise<void> {
    if ((audit.product ?? 'audit') !== 'mini') return;
    if (!audit.notifyEmail) return;
    await this.sendMiniReady(audit);
  }

  async sendMiniReady(audit: AuditRecord): Promise<NotificationRecord | null> {
    if (!audit.notifyEmail) return null;
    const locale = resolveLocale(audit.locale);
    const t = createTranslator(locale).t;
    const domain = audit.domain;
    const scoreValue = audit.score?.overall ?? 0;
    const grade = audit.score?.grade ?? '-';
    const subject = t('email.miniReady.subject', { domain });
    const heading = t('email.miniReady.heading');
    const body = t('email.miniReady.body', { domain, score: scoreValue, grade });
    const ctaLabel = t('email.miniReady.cta');
    const footer = t('email.miniReady.footer');
    const signature = t('email.signature');
    const ctaUrl = `${this.config.publicWebUrl}/mini?id=${encodeURIComponent(audit.id)}`;
    const html = renderEmailHtml(locale, { heading, body, ctaLabel, ctaUrl, footer, signature });
    const text = plainText([heading, body, `${ctaLabel}: ${ctaUrl}`, footer, signature]);
    return this.deliver({ kind: 'mini_ready', to: audit.notifyEmail, locale, subject, text, html, auditId: audit.id });
  }

  async sendCreditsPurchased(input: CreditsPurchasedEmailInput): Promise<NotificationRecord> {
    const locale = resolveLocale(input.locale);
    const t = createTranslator(locale).t;
    const subject = t('email.creditsPurchased.subject');
    const heading = t('email.creditsPurchased.heading');
    const body = t('email.creditsPurchased.body', { credits: input.credits, price: input.price, remaining: input.remaining });
    const tokenLabel = t('email.creditsPurchased.tokenLabel');
    const tokenNote = t('email.creditsPurchased.tokenNote');
    const ctaLabel = t('email.creditsPurchased.cta');
    const footer = t('email.creditsPurchased.footer');
    const signature = t('email.signature');
    const ctaUrl = `${this.config.publicWebUrl}/mini`;
    const extraHtml = `<p><strong>${escapeHtml(tokenLabel)}</strong></p><p><code>${escapeHtml(input.creditToken)}</code></p><p>${escapeHtml(tokenNote)}</p>`;
    const html = renderEmailHtml(locale, { heading, body, extraHtml, ctaLabel, ctaUrl, footer, signature });
    const text = plainText([heading, body, `${tokenLabel}: ${input.creditToken}`, tokenNote, `${ctaLabel}: ${ctaUrl}`, footer, signature]);
    return this.deliver({
      kind: 'credits_purchased',
      to: input.email,
      locale,
      subject,
      text,
      html,
      purchaseId: input.purchaseId,
    });
  }
}
