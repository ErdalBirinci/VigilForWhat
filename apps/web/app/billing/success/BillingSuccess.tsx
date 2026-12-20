'use client';

import Link from 'next/link';
import { useEffect, useMemo, useState } from 'react';
import { createTranslator } from '@vigil/i18n';
import { alertClass, cardClass, codeBlockClass, eyebrowClass, primaryButton, secondaryButton } from '../../../lib/styles';

interface PurchaseView {
  status: 'pending' | 'paid' | 'failed' | 'expired';
  packId: string;
  credits: number;
  amountCents: number;
  currency: string;
  locale?: string;
  creditsRemaining?: number;
  creditToken?: string;
}

export default function BillingSuccess({ sessionId, locale }: { sessionId: string; locale: 'en' | 'tr' }) {
  const t = useMemo(() => createTranslator(locale).t, [locale]);
  const [purchase, setPurchase] = useState<PurchaseView | null>(null);
  const [notFound, setNotFound] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!sessionId) {
      setNotFound(true);
      return;
    }
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;

    async function load() {
      try {
        const response = await fetch(`/api/billing/purchases/${encodeURIComponent(sessionId)}`, {
          cache: 'no-store',
          headers: { accept: 'application/json' },
        });
        if (cancelled) return;
        if (response.status === 404) {
          setNotFound(true);
          return;
        }
        const payload = (await response.json().catch(() => null)) as PurchaseView | null;
        if (!response.ok || !payload) {
          setError(t('billing.checkoutError'));
          return;
        }
        setPurchase(payload);
        if (payload.status === 'pending') timer = setTimeout(() => void load(), 2000);
      } catch {
        if (!cancelled) setError(t('billing.checkoutError'));
      }
    }

    void load();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [sessionId, t]);

  async function copyToken() {
    if (!purchase?.creditToken) return;
    try {
      await navigator.clipboard.writeText(purchase.creditToken);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      // The token stays selectable when clipboard access is blocked.
    }
  }

  return (
    <div className="space-y-8">
      <header className="page-hero">
        <p className={eyebrowClass}>{t('billing.successEyebrow')}</p>
        <h1 className="page-title mt-4">{t('billing.successTitle')}</h1>
      </header>

      {notFound ? (
        <section className={cardClass}>
          <h2 className="text-xl font-bold tracking-tight">{t('billing.notFoundTitle')}</h2>
          <p className="mt-2 text-sm text-slate-600">{t('billing.notFoundLead')}</p>
          <div className="mt-5">
            <Link href="/billing" className={primaryButton}>
              {t('billing.buyMore')}
            </Link>
          </div>
        </section>
      ) : null}

      {error ? (
        <div role="alert" className={alertClass}>
          {error}
        </div>
      ) : null}

      {!notFound && !purchase && !error ? (
        <section className={cardClass} aria-busy="true">
          <p role="status" className="text-sm text-slate-600">
            {t('billing.pendingTitle')}…
          </p>
        </section>
      ) : null}

      {purchase && purchase.status !== 'paid' ? (
        <section className={cardClass}>
          <h2 className="text-xl font-bold tracking-tight">{t('billing.pendingTitle')}</h2>
          <p className="mt-2 text-sm text-slate-600">{t('billing.pendingLead')}</p>
          <div className="mt-5">
            <Link href="/billing" className={secondaryButton}>
              {t('billing.buyMore')}
            </Link>
          </div>
        </section>
      ) : null}

      {purchase && purchase.status === 'paid' ? (
        <section className={cardClass}>
          <p className="text-sm text-slate-600">{t('billing.successLead')}</p>
          <div className="mt-5 grid gap-3 sm:grid-cols-2">
            <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
              <p className="text-xs font-bold uppercase tracking-wider text-slate-500">{t('billing.creditTokenLabel')}</p>
              <p className="mt-1 text-base font-bold">{t('billing.creditsAdded', { credits: purchase.credits })}</p>
            </div>
            <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
              <p className="text-xs font-bold uppercase tracking-wider text-slate-500">{t('mini.creditTokenLabel')}</p>
              <p className="mt-1 text-base font-bold">
                {purchase.creditsRemaining !== undefined
                  ? t('billing.creditsRemaining', { remaining: purchase.creditsRemaining })
                  : ''}
              </p>
            </div>
          </div>

          {purchase.creditToken ? (
            <div className="mt-5">
              <p className="text-sm font-semibold">{t('billing.creditTokenLabel')}</p>
              <div className="mt-1.5 flex flex-col gap-2 sm:flex-row sm:items-start">
                <code className={`${codeBlockClass} flex-1 break-all`}>{purchase.creditToken}</code>
                <button
                  type="button"
                  className="copy-button focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-600"
                  onClick={() => void copyToken()}
                >
                  {copied ? t('common.copied') : t('common.copy')}
                </button>
              </div>
              <p className="mt-2 text-sm text-slate-600">{t('billing.creditTokenHelp')}</p>
            </div>
          ) : null}

          <div className="mt-6 flex flex-wrap items-center gap-3">
            <Link href="/mini" className={primaryButton}>
              {t('billing.startMini')}
            </Link>
            <Link href="/billing" className={secondaryButton}>
              {t('billing.buyMore')}
            </Link>
          </div>
        </section>
      ) : null}
    </div>
  );
}
