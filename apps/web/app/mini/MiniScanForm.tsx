'use client';

import Link from 'next/link';
import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { createTranslator } from '@vigil/i18n';
import { formatUtc } from '../../lib/format';
import {
  alertClass,
  badgeClass,
  cardClass,
  checkboxClass,
  codeBlockClass,
  eyebrowClass,
  inputClass,
  linkClass,
  primaryButton,
  secondaryButton,
} from '../../lib/styles';
import type {
  ApiErrorBody,
  FindingView,
  MiniView,
  OwnershipMethod,
  Severity,
  VerificationChallenge,
} from '../../lib/types';

const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

const severityStyles: Record<Severity, string> = {
  critical: 'bg-rose-100 text-rose-800 ring-1 ring-rose-200',
  high: 'bg-orange-100 text-orange-800 ring-1 ring-orange-200',
  medium: 'bg-amber-100 text-amber-900 ring-1 ring-amber-200',
  low: 'bg-sky-100 text-sky-800 ring-1 ring-sky-200',
  info: 'bg-slate-100 text-slate-700 ring-1 ring-slate-200',
};

const smallCopyButton =
  'copy-button focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-600';

interface TurnstileApi {
  render(
    container: HTMLElement,
    options: {
      sitekey: string;
      callback: (token: string) => void;
      'error-callback'?: () => void;
      'expired-callback'?: () => void;
      theme?: 'light' | 'dark' | 'auto';
      language?: string;
    },
  ): string;
  remove(widgetId?: string): void;
  reset(widgetId?: string): void;
}

declare global {
  interface Window {
    turnstile?: TurnstileApi;
  }
}

type CaptchaState =
  | { phase: 'loading' }
  | { phase: 'error'; message: string }
  | { phase: 'local'; challengeId: string; question: string; expiresAt?: string }
  | { phase: 'turnstile'; siteKey: string };

function loadTurnstileScript(): Promise<void> {
  if (typeof window === 'undefined') return Promise.resolve();
  if (window.turnstile) return Promise.resolve();
  const existing = document.querySelector<HTMLScriptElement>('script[data-vf-turnstile]');
  if (existing) {
    return new Promise((resolve, reject) => {
      existing.addEventListener('load', () => resolve(), { once: true });
      existing.addEventListener('error', () => reject(new Error('script')), { once: true });
    });
  }
  return new Promise((resolve, reject) => {
    const script = document.createElement('script');
    script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
    script.async = true;
    script.defer = true;
    script.dataset.vfTurnstile = '1';
    script.addEventListener('load', () => resolve(), { once: true });
    script.addEventListener('error', () => reject(new Error('script')), { once: true });
    document.head.appendChild(script);
  });
}

function CopyRow({
  label,
  value,
  copied,
  onCopy,
  labelText,
  copyLabel,
  copiedLabel,
}: {
  label: string;
  value: string;
  copied: string | null;
  onCopy: (label: string, text: string) => Promise<void>;
  labelText?: string;
  copyLabel: string;
  copiedLabel: string;
}) {
  return (
    <div>
      {labelText ? <p className="text-sm font-medium text-slate-700">{labelText}</p> : null}
      <div className="mt-1.5 flex flex-col gap-2 sm:flex-row sm:items-start">
        <code className={`${codeBlockClass} flex-1`}>{value}</code>
        <button type="button" className={smallCopyButton} onClick={() => void onCopy(label, value)}>
          {copied === label ? copiedLabel : copyLabel}
          <span role="status" aria-live="polite" className="sr-only">
            {copied === label ? `${label}: ${copiedLabel}` : ''}
          </span>
        </button>
      </div>
    </div>
  );
}

function challengeFromAudit(audit: MiniView): VerificationChallenge | null {
  const verification = audit.verification;
  if (!verification || audit.status !== 'awaiting_verification' || !verification.token) return null;
  return {
    challengeHost: verification.challengeHost,
    recordType: 'TXT',
    recordValue: verification.challengeValue,
    fileUrl: verification.fileUrl,
    token: verification.token,
    expiresAt: verification.tokenExpiresAt,
  };
}

export default function MiniScanForm({ locale }: { locale: 'en' | 'tr' }) {
  const t = useMemo(() => createTranslator(locale).t, [locale]);

  const [domain, setDomain] = useState('');
  const [basis, setBasis] = useState<'owner' | 'authorised'>('owner');
  const [email, setEmail] = useState('');
  const [passiveOnly, setPassiveOnly] = useState(false);
  const [noLegalAdvice, setNoLegalAdvice] = useState(false);

  const [captcha, setCaptcha] = useState<CaptchaState>({ phase: 'loading' });
  const [captchaAnswer, setCaptchaAnswer] = useState('');
  const [turnstileToken, setTurnstileToken] = useState('');
  const turnstileContainerRef = useRef<HTMLDivElement | null>(null);
  const turnstileWidgetRef = useRef<string | null>(null);

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [audit, setAudit] = useState<MiniView | null>(null);
  const [challenge, setChallenge] = useState<VerificationChallenge | null>(null);
  const [method, setMethod] = useState<OwnershipMethod>('dns_txt');
  const [verifying, setVerifying] = useState(false);
  const [regenerating, setRegenerating] = useState(false);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [copied, setCopied] = useState<string | null>(null);

  const [creditToken, setCreditToken] = useState('');
  const [unlocking, setUnlocking] = useState(false);
  const [unlockError, setUnlockError] = useState<string | null>(null);
  const [unlockedNow, setUnlockedNow] = useState(false);
  const [singlePrice, setSinglePrice] = useState<string | null>(null);

  const pollTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const auditId = audit?.id;
  const auditStatus = audit?.status;

  const fetchCaptcha = useCallback(async () => {
    setCaptcha({ phase: 'loading' });
    setCaptchaAnswer('');
    setTurnstileToken('');
    try {
      const response = await fetch('/api/captcha/challenge', { cache: 'no-store', headers: { accept: 'application/json' } });
      const payload = (await response.json().catch(() => null)) as
        | ({ provider?: string; challengeId?: string; question?: string; expiresAt?: string; siteKey?: string } & ApiErrorBody)
        | null;
      if (!response.ok || !payload?.provider) {
        setCaptcha({ phase: 'error', message: payload?.error?.message ?? t('mini.captchaError') });
        return;
      }
      if (payload.provider === 'turnstile' && payload.siteKey) {
        setCaptcha({ phase: 'turnstile', siteKey: payload.siteKey });
      } else if (payload.challengeId && payload.question) {
        setCaptcha({
          phase: 'local',
          challengeId: payload.challengeId,
          question: payload.question,
          ...(payload.expiresAt ? { expiresAt: payload.expiresAt } : {}),
        });
      } else {
        setCaptcha({ phase: 'error', message: t('mini.captchaError') });
      }
    } catch {
      setCaptcha({ phase: 'error', message: t('mini.captchaError') });
    }
  }, [t]);

  useEffect(() => {
    void fetchCaptcha();
  }, [fetchCaptcha]);

  useEffect(() => {
    let cancelled = false;
    fetch(`/api/billing/packs?lang=${locale}`, { cache: 'no-store', headers: { accept: 'application/json' } })
      .then(async (response) => (response.ok ? ((await response.json()) as { packs?: Array<{ id: string; priceLabel: string }> }) : null))
      .then((payload) => {
        if (cancelled || !payload?.packs) return;
        const single = payload.packs.find((pack) => pack.id === 'single') ?? payload.packs[0];
        if (single) setSinglePrice(single.priceLabel);
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [locale]);

  // Turnstile widget lifecycle (only used when the server is configured for Turnstile).
  useEffect(() => {
    if (captcha.phase !== 'turnstile') return;
    let cancelled = false;
    const siteKey = captcha.siteKey;
    loadTurnstileScript()
      .then(() => {
        if (cancelled || !window.turnstile || !turnstileContainerRef.current) return;
        if (turnstileWidgetRef.current) {
          try {
            window.turnstile.remove(turnstileWidgetRef.current);
          } catch {
            // The widget may already be gone.
          }
        }
        turnstileWidgetRef.current = window.turnstile.render(turnstileContainerRef.current, {
          sitekey: siteKey,
          callback: (token) => setTurnstileToken(token),
          'error-callback': () => {
            setTurnstileToken('');
            setError(t('mini.captchaError'));
          },
          'expired-callback': () => setTurnstileToken(''),
          theme: 'light',
          language: locale === 'tr' ? 'tr' : 'en',
        });
      })
      .catch(() => {
        if (!cancelled) setError(t('mini.captchaError'));
      });
    return () => {
      cancelled = true;
      if (turnstileWidgetRef.current && window.turnstile) {
        try {
          window.turnstile.remove(turnstileWidgetRef.current);
        } catch {
          // The widget may already be gone.
        }
        turnstileWidgetRef.current = null;
      }
    };
  }, [captcha, locale, t]);

  // Poll while the scan is queued or running.
  useEffect(() => {
    if (!auditId || !auditStatus || (auditStatus !== 'queued' && auditStatus !== 'running')) return;
    let cancelled = false;
    const currentId = auditId;
    function schedule(delay: number) {
      pollTimer.current = setTimeout(() => void poll(), delay);
    }
    async function poll() {
      try {
        const response = await fetch(`/api/mini-scan/${encodeURIComponent(currentId)}`, {
          cache: 'no-store',
          headers: { accept: 'application/json' },
        });
        if (!response.ok) throw new Error('status');
        const payload = (await response.json()) as { audit?: MiniView };
        if (cancelled || !payload.audit) return;
        setAudit(payload.audit);
        if (payload.audit.status === 'queued' || payload.audit.status === 'running') schedule(1500);
      } catch {
        if (!cancelled) schedule(3000);
      }
    }
    schedule(700);
    return () => {
      cancelled = true;
      if (pollTimer.current) {
        clearTimeout(pollTimer.current);
        pollTimer.current = null;
      }
    };
  }, [auditId, auditStatus]);

  async function copyText(label: string, text: string) {
    try {
      if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
        setCopied(label);
        window.setTimeout(() => setCopied((current) => (current === label ? null : current)), 2000);
      }
    } catch {
      // Clipboard access can be blocked. The value stays selectable.
    }
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    if (!passiveOnly || !noLegalAdvice) {
      setError(t('mini.errorDeclarations'));
      return;
    }
    const trimmedEmail = email.trim();
    if (trimmedEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) {
      setError(t('mini.errorEmail'));
      return;
    }
    let captchaInput: Record<string, string>;
    if (captcha.phase === 'local') {
      if (!captchaAnswer.trim()) {
        setError(t('mini.captchaError'));
        return;
      }
      captchaInput = { provider: 'local', challengeId: captcha.challengeId, answer: captchaAnswer.trim() };
    } else if (captcha.phase === 'turnstile') {
      if (!turnstileToken) {
        setError(t('mini.captchaError'));
        return;
      }
      captchaInput = { provider: 'turnstile', token: turnstileToken };
    } else {
      setError(t('mini.captchaError'));
      return;
    }

    setSubmitting(true);
    try {
      const response = await fetch('/api/mini-scan', {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({
          domain: domain.trim(),
          basis,
          confirmations: { passiveOnly: true, noLegalAdvice: true },
          ...(trimmedEmail ? { email: trimmedEmail } : {}),
          locale,
          captcha: captchaInput,
        }),
      });
      const payload = (await response.json().catch(() => null)) as
        | ({ audit?: MiniView; verification?: VerificationChallenge } & ApiErrorBody)
        | null;
      if (!response.ok || !payload?.audit) {
        setError(payload?.error?.message ?? t('mini.errorService'));
        await fetchCaptcha();
        return;
      }
      setAudit(payload.audit);
      setChallenge(payload.verification ?? challengeFromAudit(payload.audit));
      setMethod('dns_txt');
      setVerifyError(null);
      setCopied(null);
    } catch {
      setError(t('mini.errorService'));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleVerify() {
    if (!audit || !challenge) return;
    setVerifying(true);
    setVerifyError(null);
    try {
      const response = await fetch(`/api/audits/${encodeURIComponent(audit.id)}/verify`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ method }),
      });
      const payload = (await response.json().catch(() => null)) as ({ audit?: MiniView } & ApiErrorBody) | null;
      if (!response.ok || !payload?.audit) {
        setVerifyError(payload?.error?.message ?? t('mini.captchaError'));
        return;
      }
      setAudit(payload.audit);
      setChallenge(null);
    } catch {
      setVerifyError(t('mini.errorService'));
    } finally {
      setVerifying(false);
    }
  }

  async function handleRegenerate() {
    if (!audit) return;
    setRegenerating(true);
    setVerifyError(null);
    try {
      const response = await fetch(`/api/audits/${encodeURIComponent(audit.id)}/verification-token`, {
        method: 'POST',
        headers: { accept: 'application/json' },
      });
      const payload = (await response.json().catch(() => null)) as
        | ({ audit?: MiniView; verification?: VerificationChallenge } & ApiErrorBody)
        | null;
      if (!response.ok || !payload?.audit || !payload.verification) {
        setVerifyError(payload?.error?.message ?? t('mini.errorService'));
        return;
      }
      setAudit(payload.audit);
      setChallenge(payload.verification);
      setCopied(null);
    } catch {
      setVerifyError(t('mini.errorService'));
    } finally {
      setRegenerating(false);
    }
  }

  async function handleUnlock() {
    if (!audit) return;
    if (!creditToken.trim()) {
      setUnlockError(t('mini.unlockError'));
      return;
    }
    setUnlocking(true);
    setUnlockError(null);
    try {
      const response = await fetch(`/api/mini-scan/${encodeURIComponent(audit.id)}/unlock`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ creditToken: creditToken.trim() }),
      });
      const payload = (await response.json().catch(() => null)) as ({ audit?: MiniView } & ApiErrorBody) | null;
      if (!response.ok || !payload?.audit) {
        setUnlockError(payload?.error?.message ?? t('mini.unlockError'));
        return;
      }
      setAudit({ ...payload.audit, unlocked: true });
      setUnlockedNow(true);
      setCreditToken('');
    } catch {
      setUnlockError(t('mini.unlockError'));
    } finally {
      setUnlocking(false);
    }
  }

  function resetScan() {
    setAudit(null);
    setChallenge(null);
    setError(null);
    setVerifyError(null);
    setUnlockError(null);
    setUnlockedNow(false);
    setCopied(null);
    setPassiveOnly(false);
    setNoLegalAdvice(false);
    setBasis('owner');
    setDomain('');
    setEmail('');
    setMethod('dns_txt');
    setCreditToken('');
    void fetchCaptcha();
  }


  const isLocked = Boolean(audit && audit.status === 'completed' && !audit.unlocked && !unlockedNow && !audit.unlockedAt);
  const findings: FindingView[] = audit?.findings ?? [];
  const sortedFindings = [...findings].sort(
    (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) || a.ruleId.localeCompare(b.ruleId),
  );
  const hygieneFindings = sortedFindings.filter((finding) => finding.ruleId.startsWith('M2-BASIC-'));
  const mainFindings = sortedFindings.filter((finding) => !finding.ruleId.startsWith('M2-BASIC-'));
  const totalFindings = audit?.findingCount ?? findings.length;
  const hiddenCount = Math.max(0, totalFindings - findings.length);

  return (
    <div className="space-y-8">
      <header className="page-hero">
        <p className={eyebrowClass}>{t('mini.eyebrow')}</p>
        <h1 className="page-title mt-4">{t('mini.title')}</h1>
        <p className="page-lead mt-4">{t('mini.lead')}</p>
      </header>

      {!audit ? (
        <section aria-labelledby="mini-step1-heading" className={cardClass}>
          <h2 id="mini-step1-heading" className="text-xl font-bold tracking-tight">
            {t('mini.step1Heading')}
          </h2>
          <p className="mt-2 text-sm text-slate-600">{t('mini.step1Help')}</p>

          <form className="mt-6 space-y-6" onSubmit={(event) => void handleSubmit(event)} aria-busy={submitting}>
            {error ? (
              <div role="alert" className={alertClass}>
                {error}
              </div>
            ) : null}

            <div>
              <label htmlFor="mini-domain" className="block text-sm font-semibold">
                {t('mini.domainLabel')}
              </label>
              <input
                id="mini-domain"
                name="domain"
                type="text"
                inputMode="url"
                autoComplete="off"
                spellCheck={false}
                required
                maxLength={2048}
                placeholder={t('mini.domainPlaceholder')}
                value={domain}
                onChange={(event) => setDomain(event.target.value)}
                disabled={submitting}
                aria-describedby="mini-domain-help"
                className={inputClass}
              />
              <p id="mini-domain-help" className="mt-1.5 text-sm text-slate-600">
                {t('mini.domainHelp')}
              </p>
            </div>

            <div>
              <label htmlFor="mini-basis" className="block text-sm font-semibold">
                {t('mini.basisLabel')}
              </label>
              <select
                id="mini-basis"
                name="basis"
                value={basis}
                onChange={(event) => setBasis(event.target.value === 'authorised' ? 'authorised' : 'owner')}
                disabled={submitting}
                aria-describedby="mini-basis-help"
                className={inputClass}
              >
                <option value="owner">{t('mini.basisOwner')}</option>
                <option value="authorised">{t('mini.basisAuthorised')}</option>
              </select>
              <p id="mini-basis-help" className="mt-1.5 text-sm text-slate-600">
                {t('mini.basisHelp')}
              </p>
            </div>

            <div>
              <label htmlFor="mini-email" className="block text-sm font-semibold">
                {t('mini.emailLabel')}
              </label>
              <input
                id="mini-email"
                name="email"
                type="email"
                autoComplete="email"
                maxLength={254}
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                disabled={submitting}
                aria-describedby="mini-email-help"
                className={inputClass}
              />
              <p id="mini-email-help" className="mt-1.5 text-sm text-slate-600">
                {t('mini.emailHelp')}
              </p>
            </div>

            <fieldset className="space-y-3">
              <legend className="text-sm font-semibold">{t('mini.declarationsLegend')}</legend>
              <label className="flex items-start gap-3 text-sm text-slate-700">
                <input
                  type="checkbox"
                  name="passiveOnly"
                  checked={passiveOnly}
                  onChange={(event) => setPassiveOnly(event.target.checked)}
                  disabled={submitting}
                  required
                  className={checkboxClass}
                />
                <span>{t('mini.passiveDeclaration')}</span>
              </label>
              <label className="flex items-start gap-3 text-sm text-slate-700">
                <input
                  type="checkbox"
                  name="noLegalAdvice"
                  checked={noLegalAdvice}
                  onChange={(event) => setNoLegalAdvice(event.target.checked)}
                  disabled={submitting}
                  required
                  className={checkboxClass}
                />
                <span>{t('mini.noAdviceDeclaration')}</span>
              </label>
            </fieldset>

            <fieldset className="rounded-2xl border border-white/90 bg-white/65 p-4 shadow-[inset_0_1px_0_rgba(255,255,255,0.95),0_16px_30px_-26px_rgba(20,57,102,0.4)] sm:p-5">
              <legend className="px-1 text-sm font-semibold">{t('mini.captchaLabel')}</legend>
              {captcha.phase === 'loading' ? (
                <p role="status" className="text-sm text-slate-600">
                  {t('mini.captchaLoading')}
                </p>
              ) : null}
              {captcha.phase === 'error' ? (
                <div className="space-y-2">
                  <p role="alert" className="text-sm text-rose-800">
                    {captcha.message}
                  </p>
                  <button type="button" className={secondaryButton} onClick={() => void fetchCaptcha()}>
                    {t('mini.captchaLabel')}
                  </button>
                </div>
              ) : null}
              {captcha.phase === 'local' ? (
                <div>
                  <p className="text-sm text-slate-700">{t('mini.captchaQuestion', { question: captcha.question })}</p>
                  <label htmlFor="mini-captcha-answer" className="mt-3 block text-sm font-semibold">
                    {t('mini.captchaAnswerLabel')}
                  </label>
                  <input
                    id="mini-captcha-answer"
                    name="captchaAnswer"
                    type="text"
                    inputMode="numeric"
                    autoComplete="off"
                    maxLength={8}
                    value={captchaAnswer}
                    onChange={(event) => setCaptchaAnswer(event.target.value)}
                    disabled={submitting}
                    aria-describedby="mini-captcha-help"
                    className={`${inputClass} max-w-[10rem]`}
                  />
                  <p id="mini-captcha-help" className="mt-1.5 text-sm text-slate-600">
                    {t('mini.captchaAnswerHelp')}
                  </p>
                </div>
              ) : null}
              {captcha.phase === 'turnstile' ? (
                <div>
                  <div ref={turnstileContainerRef} />
                  <p className="mt-2 text-sm text-slate-600">{t('mini.captchaTurnstileHelp')}</p>
                </div>
              ) : null}
            </fieldset>

            <div className="flex flex-wrap items-center gap-4">
              <button
                type="submit"
                className={primaryButton}
                disabled={submitting || captcha.phase === 'loading' || captcha.phase === 'error'}
              >
                {submitting ? t('mini.submitting') : t('mini.submit')}
              </button>
              <p className="text-sm text-slate-600">{t('mini.step1Help')}</p>
            </div>
          </form>
        </section>
      ) : null}

      {audit && challenge && audit.status === 'awaiting_verification' ? (
        <section aria-labelledby="mini-step2-heading" className={cardClass}>
          <h2 id="mini-step2-heading" className="text-xl font-bold tracking-tight">
            {t('mini.step2Heading', { domain: audit.domain })}
          </h2>
          <p className="mt-2 max-w-2xl text-sm text-slate-600">
            {t('mini.step2Help', { expiresAt: formatUtc(challenge.expiresAt) })}
          </p>

          <div className="mt-4">
            <CopyRow
              label="Audit ID"
              value={audit.id}
              copied={copied}
              onCopy={copyText}
              labelText={t('mini.auditIdLabel')}
              copyLabel={t('common.copy')}
              copiedLabel={t('common.copied')}
            />
          </div>

          <fieldset className="mt-6">
            <legend className="text-sm font-semibold">{t('mini.methodLegend')}</legend>
            <div className="mt-2 grid gap-3 sm:grid-cols-2">
              {(
                [
                  { value: 'dns_txt' as const, title: t('mini.methodDnsTitle'), description: t('mini.methodDnsDescription') },
                  { value: 'well_known_file' as const, title: t('mini.methodFileTitle'), description: t('mini.methodFileDescription') },
                ]
              ).map((option) => (
                <label
                  key={option.value}
                  className={`flex cursor-pointer items-start gap-3 rounded-xl border p-4 transition-colors ${
                    method === option.value
                      ? 'border-emerald-600 bg-emerald-50'
                      : 'border-slate-200 bg-white hover:border-slate-300'
                  }`}
                >
                  <input
                    type="radio"
                    name="mini-verification-method"
                    value={option.value}
                    checked={method === option.value}
                    onChange={() => {
                      setMethod(option.value);
                      setVerifyError(null);
                    }}
                    disabled={verifying || regenerating}
                    className="mt-1 h-4 w-4 accent-emerald-700"
                  />
                  <span>
                    <span className="block text-sm font-semibold">{option.title}</span>
                    <span className="mt-0.5 block text-sm text-slate-600">{option.description}</span>
                  </span>
                </label>
              ))}
            </div>
          </fieldset>

          <div className="mt-6 rounded-2xl border border-white/90 bg-white/65 p-4 shadow-[inset_0_1px_0_rgba(255,255,255,0.95),0_16px_30px_-26px_rgba(20,57,102,0.4)] sm:p-5">
            {method === 'dns_txt' ? (
              <div>
                <h3 className="text-base font-semibold">{t('mini.dnsHeading')}</h3>
                <ol className="mt-3 space-y-4 text-sm">
                  <li>
                    <CopyRow
                      label="DNS record host"
                      value={challenge.challengeHost}
                      copied={copied}
                      onCopy={copyText}
                      labelText={t('mini.dnsHostLabel')}
                      copyLabel={t('common.copy')}
                      copiedLabel={t('common.copied')}
                    />
                  </li>
                  <li>
                    <CopyRow
                      label="DNS record value"
                      value={challenge.recordValue}
                      copied={copied}
                      onCopy={copyText}
                      labelText={t('mini.dnsValueLabel')}
                      copyLabel={t('common.copy')}
                      copiedLabel={t('common.copied')}
                    />
                  </li>
                  <li className="text-slate-700">{t('mini.dnsStep3')}</li>
                </ol>
              </div>
            ) : (
              <div>
                <h3 className="text-base font-semibold">{t('mini.fileHeading')}</h3>
                <ol className="mt-3 space-y-4 text-sm">
                  <li>
                    <CopyRow
                      label="Verification file URL"
                      value={challenge.fileUrl}
                      copied={copied}
                      onCopy={copyText}
                      labelText={t('mini.fileUrlLabel')}
                      copyLabel={t('common.copy')}
                      copiedLabel={t('common.copied')}
                    />
                  </li>
                  <li>
                    <CopyRow
                      label="Verification file content"
                      value={challenge.token}
                      copied={copied}
                      onCopy={copyText}
                      labelText={t('mini.fileValueLabel')}
                      copyLabel={t('common.copy')}
                      copiedLabel={t('common.copied')}
                    />
                  </li>
                  <li className="text-slate-700">{t('mini.fileStep3')}</li>
                </ol>
              </div>
            )}
          </div>

          {verifyError ? (
            <div role="alert" className={`${alertClass} mt-5`}>
              {verifyError}
            </div>
          ) : null}

          <div className="mt-6 flex flex-wrap items-center gap-3">
            <button type="button" className={primaryButton} onClick={() => void handleVerify()} disabled={verifying || regenerating}>
              {verifying ? t('mini.verifying') : t('mini.verifyOwnership')}
            </button>
            <button
              type="button"
              className={secondaryButton}
              onClick={() => void handleRegenerate()}
              disabled={verifying || regenerating}
            >
              {regenerating ? t('mini.regenerating') : t('mini.regenerateToken')}
            </button>
          </div>
        </section>
      ) : null}

      {audit && (audit.status === 'queued' || audit.status === 'running') ? (
        <section aria-labelledby="mini-step3-heading" className={cardClass} aria-busy="true">
          <h2 id="mini-step3-heading" className="text-xl font-bold tracking-tight">
            {t('mini.resultEyebrow')}
          </h2>
          <div className="mt-4 flex items-start gap-4">
            <span
              aria-hidden="true"
              className="mt-1 h-6 w-6 shrink-0 animate-spin rounded-full border-2 border-slate-300 border-t-emerald-700"
            />
            <div>
              <p role="status" aria-live="polite" className="font-medium">
                {audit.status === 'queued'
                  ? t('mini.queued', { domain: audit.domain })
                  : t('mini.running', { domain: audit.domain })}
              </p>
              <p className="mt-2 text-sm text-slate-600">{t('mini.pollingNote')}</p>
            </div>
          </div>
          <div className="mt-5">
            <CopyRow
              label="Audit ID"
              value={audit.id}
              copied={copied}
              onCopy={copyText}
              labelText={t('mini.auditIdLabel')}
              copyLabel={t('common.copy')}
              copiedLabel={t('common.copied')}
            />
          </div>
        </section>
      ) : null}

      {audit && audit.status === 'failed' ? (
        <section aria-labelledby="mini-failed-heading" className={cardClass}>
          <h2 id="mini-failed-heading" className="text-xl font-bold tracking-tight">
            {t('mini.failedHeading')}
          </h2>
          <div role="alert" className={`${alertClass} mt-4`}>
            {audit.failureReason ?? t('mini.failedHelp', { id: audit.id })}
          </div>
          <button type="button" className={`${primaryButton} mt-5`} onClick={resetScan}>
            {t('mini.newScan')}
          </button>
        </section>
      ) : null}

      {audit && audit.status === 'completed' && audit.score ? (
        <section aria-labelledby="mini-result-heading" className="space-y-6">
          <div className={cardClass}>
            <p className={eyebrowClass}>{t('mini.resultEyebrow')}</p>
            <h2 id="mini-result-heading" className="mt-2 text-2xl font-extrabold tracking-tight">
              {t('mini.resultHeading', { domain: audit.domain })}
            </h2>

            <div className="mt-5 grid gap-3 sm:grid-cols-3">
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
                <p className="text-xs font-bold uppercase tracking-wider text-slate-500">{t('mini.scoreLabel')}</p>
                <p className="mt-1 text-3xl font-extrabold">
                  {audit.score.overall}
                  <span className="text-base font-medium text-slate-500">/100</span>
                </p>
                {audit.score.grade ? (
                  <p className="mt-1 text-sm font-semibold">{t('mini.gradeLabel', { grade: audit.score.grade })}</p>
                ) : null}
              </div>
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
                <p className="text-xs font-bold uppercase tracking-wider text-slate-500">{t('mini.topFindings')}</p>
                <p className="mt-1 text-3xl font-extrabold">{totalFindings}</p>
              </div>
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
                <p className="text-xs font-bold uppercase tracking-wider text-slate-500">{t('mini.auditIdLabel')}</p>
                <p className="mt-1 break-all font-mono text-xs">{audit.id}</p>
              </div>
            </div>

            {isLocked ? (
              <div className="mt-5 rounded-2xl border border-amber-200/80 bg-gradient-to-br from-amber-50 to-orange-50 px-4 py-3.5 text-sm text-amber-950">
                <p className="font-bold">{t('mini.reportLocked')}</p>
                <p className="mt-1">{t('mini.lockedNote')}</p>
              </div>
            ) : (
              <div className="mt-5 rounded-2xl border border-emerald-300/80 bg-gradient-to-br from-emerald-50 to-teal-50 px-4 py-3.5 text-sm text-emerald-950">
                <p className="font-bold">{t('mini.unlocked')}</p>
              </div>
            )}

            <div className="mt-6">
              <h3 className="text-base font-semibold">{t('mini.topFindings')}</h3>
              {mainFindings.length === 0 && hygieneFindings.length === 0 ? (
                <p className="mt-2 text-sm text-slate-700">{t('mini.noFindings')}</p>
              ) : (
                <ul className="mt-3 space-y-3">
                  {(isLocked ? mainFindings : sortedFindings).map((finding, index) => (
                    <li key={`${finding.ruleId}-${index}`} className="rounded-xl border border-slate-200 bg-white p-4">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className={`${badgeClass} ${severityStyles[finding.severity]}`}>{finding.severity}</span>
                        <h4 className="text-sm font-bold">{finding.title}</h4>
                      </div>
                      <p className="mt-2 text-sm text-slate-700">{finding.message}</p>
                      {!isLocked ? (
                        <>
                          <p className="mt-2 text-sm text-slate-700">
                            <strong>{t('report.remediation')}:</strong> {finding.remediation}
                          </p>
                          <p className="mt-2 text-xs text-slate-500">
                            {finding.ruleId} · {finding.confidence} ·{' '}
                            {finding.needsHumanVerification ? t('report.needsHumanVerification') : t('report.automatedObservation')}
                          </p>
                        </>
                      ) : null}
                    </li>
                  ))}
                </ul>
              )}
              {isLocked && hiddenCount > 0 ? (
                <p className="mt-3 text-sm text-slate-600">{t('mini.hiddenFindings', { count: hiddenCount })}</p>
              ) : null}
            </div>

            <div className="mt-6">
              <h3 className="text-base font-semibold">{t('mini.hygieneHeading')}</h3>
              <p className="mt-1 text-sm text-slate-600">{t('mini.hygieneLead')}</p>
              {hygieneFindings.length === 0 ? (
                <p className="mt-2 text-sm text-slate-700">{t('mini.hygieneNone')}</p>
              ) : (
                <ul className="mt-3 space-y-2">
                  {hygieneFindings.map((finding, index) => (
                    <li key={`${finding.ruleId}-${index}`} className="rounded-xl border border-slate-200 bg-white p-3 text-sm">
                      <span className="font-semibold">{finding.title}</span>
                      <span className="mt-1 block text-slate-600">{finding.message}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>

          {isLocked ? (
            <div className={cardClass} aria-labelledby="mini-unlock-heading">
              <h3 id="mini-unlock-heading" className="text-lg font-extrabold tracking-tight">
                {t('mini.unlockHeading')}
              </h3>
              <p className="mt-2 text-sm text-slate-600">{t('mini.unlockLead')}</p>
              {unlockError ? (
                <div role="alert" className={`${alertClass} mt-4`}>
                  {unlockError}
                </div>
              ) : null}
              <div className="mt-4">
                <label htmlFor="mini-credit-token" className="block text-sm font-semibold">
                  {t('mini.creditTokenLabel')}
                </label>
                <input
                  id="mini-credit-token"
                  name="creditToken"
                  type="text"
                  autoComplete="off"
                  spellCheck={false}
                  placeholder={t('mini.creditTokenPlaceholder')}
                  value={creditToken}
                  onChange={(event) => setCreditToken(event.target.value)}
                  disabled={unlocking}
                  className={`${inputClass} font-mono`}
                />
              </div>
              <div className="mt-4 flex flex-wrap items-center gap-3">
                <button type="button" className={primaryButton} onClick={() => void handleUnlock()} disabled={unlocking}>
                  {unlocking ? t('mini.unlocking') : t('mini.unlockButton')}
                </button>
                <Link href="/billing" className={secondaryButton}>
                  {t('mini.buyCredits')}
                </Link>
                {singlePrice ? <span className="text-sm text-slate-600">{t('mini.priceLine', { price: singlePrice })}</span> : null}
              </div>
            </div>
          ) : (
            <div className={cardClass} aria-labelledby="mini-links-heading">
              <h3 id="mini-links-heading" className="text-lg font-extrabold tracking-tight">
                {t('mini.fullReportLinks')}
              </h3>
              {audit.seal ? (
                <div className="mt-3 space-y-1 text-sm text-slate-600">
                  <p>
                    {audit.seal.ruleVersion} · {audit.seal.entryCount} · {formatUtc(audit.seal.sealedAt)}
                  </p>
                  <code className={`${codeBlockClass} break-all`}>{audit.seal.headHash}</code>
                </div>
              ) : null}
              <div className="mt-5 flex flex-wrap gap-3">
                <a href={`/report/${encodeURIComponent(audit.id)}?lang=${locale}`} className={primaryButton}>
                  {t('common.openReport')}
                </a>
                <a href={`/report/${encodeURIComponent(audit.id)}/pdf?lang=${locale}`} className={secondaryButton}>
                  {t('common.downloadPdf')}
                </a>
                <a href={`/api/audits/${encodeURIComponent(audit.id)}/export.json?lang=${locale}`} className={secondaryButton}>
                  {t('common.downloadJson')}
                </a>
                <a href={`/report/${encodeURIComponent(audit.id)}/csv?lang=${locale}`} className={secondaryButton}>
                  {t('common.downloadCsv')}
                </a>
                <Link href={`/verify?id=${encodeURIComponent(audit.id)}`} className={linkClass}>
                  {t('common.verifyReport')}
                </Link>
              </div>
            </div>
          )}

          <button type="button" onClick={resetScan} className={`${linkClass} inline-block text-sm`}>
            {t('mini.newScan')}
          </button>
        </section>
      ) : null}
    </div>
  );
}
