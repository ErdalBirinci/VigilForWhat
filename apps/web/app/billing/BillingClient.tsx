'use client';

import Link from 'next/link';
import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { createTranslator } from '@vigil/i18n';
import { alertClass, cardClass, checkboxClass, eyebrowClass, linkClass, primaryButton } from '../../lib/styles';
import type { ApiErrorBody } from '../../lib/types';

interface PackView {
  id: string;
  credits: number;
  amountCents: number;
  currency: string;
  priceLabel: string;
  name: string;
}

interface PacksResponse {
  currency: string;
  legalVersion: string;
  withdrawalVersion: string;
  packs: PackView[];
}

export default function BillingClient({ locale }: { locale: 'en' | 'tr' }) {
  const t = useMemo(() => createTranslator(locale).t, [locale]);
  const [packs, setPacks] = useState<PacksResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [selectedPack, setSelectedPack] = useState('single');
  const [acknowledged, setAcknowledged] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [checkoutError, setCheckoutError] = useState<string | null>(null);
  const [notConfigured, setNotConfigured] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setLoadError(null);
    fetch(`/api/billing/packs?lang=${locale}`, { cache: 'no-store', headers: { accept: 'application/json' } })
      .then(async (response) => {
        const payload = (await response.json().catch(() => null)) as (PacksResponse & ApiErrorBody) | null;
        if (!response.ok || !payload?.packs) throw new Error(payload?.error?.message ?? 'packs');
        return payload;
      })
      .then((payload) => {
        if (cancelled) return;
        setPacks(payload);
        if (payload.packs.length > 0 && !payload.packs.some((pack) => pack.id === selectedPack)) {
          setSelectedPack(payload.packs[0].id);
        }
      })
      .catch(() => {
        if (!cancelled) setLoadError(t('billing.checkoutError'));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [locale, t]);

  async function handleCheckout(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!packs || !acknowledged) return;
    setSubmitting(true);
    setCheckoutError(null);
    setNotConfigured(false);
    try {
      const response = await fetch('/api/billing/checkout', {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({
          packId: selectedPack,
          withdrawalAcknowledged: true,
          withdrawalVersion: packs.withdrawalVersion,
          locale,
        }),
      });
      const payload = (await response.json().catch(() => null)) as
        | ({ purchaseId?: string; checkoutUrl?: string } & ApiErrorBody)
        | null;
      if (!response.ok || !payload?.checkoutUrl) {
        if (payload?.error?.code === 'BILLING_NOT_CONFIGURED' || response.status === 503) {
          setNotConfigured(true);
        } else {
          setCheckoutError(payload?.error?.message ?? t('billing.checkoutError'));
        }
        return;
      }
      window.location.assign(payload.checkoutUrl);
    } catch {
      setCheckoutError(t('billing.checkoutError'));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="space-y-8">
      <header className="page-hero">
        <p className={eyebrowClass}>{t('billing.eyebrow')}</p>
        <h1 className="page-title mt-4">{t('billing.title')}</h1>
        <p className="page-lead mt-4">{t('billing.lead')}</p>
      </header>

      {notConfigured ? (
        <div role="alert" className="rounded-2xl border border-amber-300/80 bg-gradient-to-br from-amber-50 to-orange-50 px-4 py-3.5 text-sm text-amber-950">
          {t('billing.notConfigured')}
        </div>
      ) : null}

      {loading ? (
        <section className={cardClass} aria-busy="true">
          <p role="status" className="text-sm text-slate-600">
            {t('billing.eyebrow')}…
          </p>
        </section>
      ) : null}

      {loadError ? (
        <div role="alert" className={alertClass}>
          {loadError}
        </div>
      ) : null}

      {packs ? (
        <form onSubmit={(event) => void handleCheckout(event)} className="space-y-6" aria-busy={submitting}>
          <fieldset>
            <legend className="sr-only">{t('billing.eyebrow')}</legend>
            <div className="grid gap-4 md:grid-cols-3">
              {packs.packs.map((pack) => {
                const selected = selectedPack === pack.id;
                return (
                  <label
                    key={pack.id}
                    className={`glass-card card-lift block cursor-pointer p-6 transition-colors ${
                      selected ? 'ring-2 ring-teal-600 ring-offset-2 ring-offset-slate-50' : ''
                    }`}
                  >
                    <input
                      type="radio"
                      name="packId"
                      value={pack.id}
                      checked={selected}
                      onChange={() => {
                        setSelectedPack(pack.id);
                        setCheckoutError(null);
                      }}
                      disabled={submitting}
                      className="sr-only"
                    />
                    <span className="flex items-start justify-between gap-3">
                      <span className="text-base font-extrabold tracking-tight text-slate-900">{pack.name}</span>
                      <span
                        aria-hidden="true"
                        className={`mt-1 inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full border-2 ${
                          selected ? 'border-teal-600 bg-teal-600' : 'border-slate-300 bg-white'
                        }`}
                      >
                        {selected ? <span className="h-2 w-2 rounded-full bg-white" /> : null}
                      </span>
                    </span>
                    <span className="mt-3 block text-3xl font-black tracking-tight text-slate-950">{pack.priceLabel}</span>
                    <span className="mt-2 block text-sm font-semibold text-slate-600">
                      {t('billing.creditsCount', { credits: pack.credits })}
                    </span>
                  </label>
                );
              })}
            </div>
          </fieldset>

          <section className={cardClass}>
            <p className="text-sm text-slate-600">{t('billing.pricesNote')}</p>
            <label className="mt-5 flex items-start gap-3 text-sm text-slate-700">
              <input
                type="checkbox"
                name="withdrawalAcknowledged"
                checked={acknowledged}
                onChange={(event) => setAcknowledged(event.target.checked)}
                disabled={submitting}
                required
                className={checkboxClass}
              />
              <span>{t('billing.withdrawalLabel')}</span>
            </label>
            <p className="mt-2 pl-7 text-sm text-slate-600">{t('billing.withdrawalHelp')}</p>

            {checkoutError ? (
              <div role="alert" className={`${alertClass} mt-5`}>
                {checkoutError}
              </div>
            ) : null}

            <div className="mt-6 flex flex-wrap items-center gap-4">
              <button type="submit" className={primaryButton} disabled={submitting || !acknowledged}>
                {submitting ? t('billing.redirecting') : t('billing.continueCheckout')}
              </button>
              <Link href="/legal/terms" className={`${linkClass} text-sm`}>
                {t('footer.linkTerms')}
              </Link>
              <Link href="/legal/privacy" className={`${linkClass} text-sm`}>
                {t('footer.linkPrivacy')}
              </Link>
            </div>
          </section>
        </form>
      ) : null}
    </div>
  );
}
