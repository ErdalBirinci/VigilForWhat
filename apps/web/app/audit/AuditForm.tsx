'use client';

import Link from 'next/link';
import { useEffect, useRef, useState, type FormEvent } from 'react';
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
  AuditView,
  FindingView,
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

const smallCopyButton = 'copy-button focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-600';
const headingFocusClass = 'focus:outline-none';
const stepHeadingClass = 'text-xl font-bold tracking-tight';
const helperTextClass = 'text-sm text-slate-600';
const bodyTextClass = 'text-sm text-slate-700';
const emphasisTextClass = 'font-semibold text-slate-900';
const fieldLabelClass = 'block text-sm font-semibold';
const checkboxLabelClass = 'flex items-start gap-3 text-sm text-slate-700';
const metaLabelClass = 'text-xs font-bold uppercase tracking-wider text-slate-500';
const statCardClass = 'rounded-xl border border-slate-200 bg-slate-50 p-4';
const findingCardClass = 'rounded-xl border border-slate-200 bg-white p-4';
const detailNoteClass = 'mt-2 text-xs text-slate-500';
const subheadingClass = 'text-base font-semibold';

function challengeFromAudit(audit: AuditView): VerificationChallenge | null {
  const verification = audit.verification;
  if (audit.status !== 'awaiting_verification' || !verification.token) return null;
  return {
    challengeHost: verification.challengeHost,
    recordType: 'TXT',
    recordValue: verification.challengeValue,
    fileUrl: verification.fileUrl,
    token: verification.token,
    expiresAt: verification.tokenExpiresAt,
  };
}

function CopyRow({
  label,
  value,
  copied,
  onCopy,
  labelText,
}: {
  label: string;
  value: string;
  copied: string | null;
  onCopy: (label: string, text: string) => Promise<void>;
  labelText?: string;
}) {
  return (
    <div>
      {labelText ? <p className="text-sm font-medium text-slate-700">{labelText}</p> : null}
      <div className="mt-1.5 flex flex-col gap-2 sm:flex-row sm:items-start">
        <code className={`${codeBlockClass} flex-1`}>{value}</code>
        <button type="button" className={smallCopyButton} onClick={() => void onCopy(label, value)}>
          {copied === label ? 'Copied' : 'Copy'}
          <span role="status" aria-live="polite" className="sr-only">
            {copied === label ? `${label} copied to clipboard` : ''}
          </span>
        </button>
      </div>
    </div>
  );
}

export default function AuditForm() {
  const [domain, setDomain] = useState('');
  const [basis, setBasis] = useState<'owner' | 'authorised'>('owner');
  const [passiveOnly, setPassiveOnly] = useState(false);
  const [noLegalAdvice, setNoLegalAdvice] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [audit, setAudit] = useState<AuditView | null>(null);
  const [challenge, setChallenge] = useState<VerificationChallenge | null>(null);
  const [method, setMethod] = useState<OwnershipMethod>('dns_txt');
  const [verifying, setVerifying] = useState(false);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [regenerating, setRegenerating] = useState(false);
  const [statusMessage, setStatusMessage] = useState('');
  const [copied, setCopied] = useState<string | null>(null);

  const stepHeadingRef = useRef<HTMLHeadingElement | null>(null);
  const domainRef = useRef<HTMLInputElement | null>(null);
  const pollTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const auditId = audit?.id;
  const auditStatus = audit?.status;

  // Move focus to the new step heading when the audit moves to another stage.
  useEffect(() => {
    if (auditStatus) stepHeadingRef.current?.focus();
  }, [auditStatus]);

  // Poll while the job is queued or running. Stops as soon as the audit completes or fails.
  useEffect(() => {
    if (!auditId || !auditStatus || (auditStatus !== 'queued' && auditStatus !== 'running')) return;
    let cancelled = false;
    const currentId = auditId;

    function schedule(delay: number) {
      pollTimer.current = setTimeout(() => {
        void poll();
      }, delay);
    }

    async function poll() {
      try {
        const response = await fetch(`/api/audits/${encodeURIComponent(currentId)}`, {
          cache: 'no-store',
          headers: { accept: 'application/json' },
        });
        if (!response.ok) throw new Error('status');
        const payload = (await response.json()) as { audit?: AuditView };
        if (cancelled || !payload.audit) return;
        setAudit(payload.audit);
        if (payload.audit.status === 'queued' || payload.audit.status === 'running') schedule(1500);
      } catch {
        if (!cancelled) schedule(3000);
      }
    }

    schedule(600);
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
      // Clipboard access can be blocked. The value remains selectable on the page.
    }
  }

  async function refreshAudit(currentId: string): Promise<AuditView | null> {
    try {
      const response = await fetch(`/api/audits/${encodeURIComponent(currentId)}`, {
        cache: 'no-store',
        headers: { accept: 'application/json' },
      });
      if (!response.ok) return null;
      const payload = (await response.json()) as { audit?: AuditView };
      if (!payload.audit) return null;
      setAudit(payload.audit);
      const nextChallenge = challengeFromAudit(payload.audit);
      if (nextChallenge) setChallenge(nextChallenge);
      return payload.audit;
    } catch {
      return null;
    }
  }

  async function handleCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    if (!passiveOnly || !noLegalAdvice) {
      setError('Confirm both declarations before you continue.');
      return;
    }
    setSubmitting(true);
    try {
      const response = await fetch('/api/audits', {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({
          domain: domain.trim(),
          basis,
          confirmations: { passiveOnly: true, noLegalAdvice: true },
        }),
      });
      const payload = (await response.json().catch(() => null)) as
        | ({ audit?: AuditView; verification?: VerificationChallenge } & ApiErrorBody)
        | null;
      if (!response.ok || !payload?.audit || !payload.verification) {
        setError(payload?.error?.message ?? 'The audit request could not be created. Check the domain and try again.');
        return;
      }
      setAudit(payload.audit);
      setChallenge(payload.verification);
      setMethod('dns_txt');
      setVerifyError(null);
      setStatusMessage('');
      setCopied(null);
    } catch {
      setError('The audit service could not be reached. Check your connection and try again.');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleVerify() {
    if (!audit || !challenge) return;
    setVerifying(true);
    setVerifyError(null);
    setStatusMessage('');
    try {
      const response = await fetch(`/api/audits/${encodeURIComponent(audit.id)}/verify`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ method }),
      });
      const payload = (await response.json().catch(() => null)) as ({ audit?: AuditView } & ApiErrorBody) | null;
      if (!response.ok || !payload?.audit) {
        setVerifyError(payload?.error?.message ?? 'Ownership could not be verified. Check the value and try again.');
        await refreshAudit(audit.id);
        return;
      }
      const nextAudit = payload.audit;
      setAudit(nextAudit);
      setChallenge(null);
      setStatusMessage(
        nextAudit.status === 'queued'
          ? 'Ownership verified. The audit is queued.'
          : nextAudit.status === 'running'
            ? 'Ownership verified. The audit is running.'
            : 'Ownership verified.',
      );
    } catch {
      setVerifyError('The audit service could not be reached. Check your connection and try again.');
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
        | ({ audit?: AuditView; verification?: VerificationChallenge } & ApiErrorBody)
        | null;
      if (!response.ok || !payload?.audit || !payload.verification) {
        setVerifyError(payload?.error?.message ?? 'A new verification token could not be generated. Try again.');
        return;
      }
      setAudit(payload.audit);
      setChallenge(payload.verification);
      setStatusMessage('A new verification token was generated. The previous value no longer works.');
      setCopied(null);
    } catch {
      setVerifyError('The audit service could not be reached. Check your connection and try again.');
    } finally {
      setRegenerating(false);
    }
  }

  function resetForm() {
    setAudit(null);
    setChallenge(null);
    setError(null);
    setVerifyError(null);
    setStatusMessage('');
    setCopied(null);
    setPassiveOnly(false);
    setNoLegalAdvice(false);
    setBasis('owner');
    setDomain('');
    setMethod('dns_txt');
    window.setTimeout(() => domainRef.current?.focus(), 0);
  }

  return (
    <div className="space-y-8">
      <header className="page-hero">
        <p className={eyebrowClass}>Phase 1 · Module M1</p>
        <h1 className="page-title mt-4">Email and domain security audit</h1>
        <p className="page-lead mt-4">
          Passive checks only: public DNS, RDAP, a validating DNS-over-HTTPS resolver, STARTTLS on MX hosts and a small number
          of ordinary HTTPS GET requests. The audit starts only after you prove control of the domain.
        </p>
      </header>

      {!audit ? (
        <section aria-labelledby="step1-heading" className={cardClass}>
          <h2 id="step1-heading" className={stepHeadingClass}>
            Step 1: choose the target and declare your basis
          </h2>
          <p className={`mt-2 ${helperTextClass}`}>
            Enter a bare domain name. No checks run until Step 2 is complete.
          </p>

          <form className="mt-6 space-y-6" onSubmit={(event) => void handleCreate(event)} aria-busy={submitting} noValidate={false}>
            {error ? (
              <div id="form-error" role="alert" className={alertClass}>
                {error}
              </div>
            ) : null}

            <div>
              <label htmlFor="domain" className={fieldLabelClass}>
                Domain name
              </label>
              <input
                ref={domainRef}
                id="domain"
                name="domain"
                type="text"
                inputMode="url"
                autoComplete="off"
                spellCheck={false}
                required
                maxLength={2048}
                placeholder="example.com"
                value={domain}
                onChange={(event) => setDomain(event.target.value)}
                disabled={submitting}
                aria-describedby="domain-help"
                className={inputClass}
              />
              <p id="domain-help" className={`mt-1.5 ${helperTextClass}`}>
                For example example.com. Do not include https://, a path or a port.
              </p>
            </div>

            <div>
              <label htmlFor="basis" className={fieldLabelClass}>
                Your basis for this audit
              </label>
              <select
                id="basis"
                name="basis"
                value={basis}
                onChange={(event) => setBasis(event.target.value === 'authorised' ? 'authorised' : 'owner')}
                disabled={submitting}
                aria-describedby="basis-help"
                className={inputClass}
              >
                <option value="owner">I own this domain</option>
                <option value="authorised">I am authorised by the domain owner</option>
              </select>
              <p id="basis-help" className={`mt-1.5 ${helperTextClass}`}>
                Module M1 is limited to domains you own or are authorised to assess. Third-party due diligence is not
                available for M1 in Phase 1.
              </p>
            </div>

            <fieldset className="space-y-3">
              <legend className="text-sm font-semibold">Declarations (both required)</legend>
              <label className={checkboxLabelClass}>
                <input
                  type="checkbox"
                  name="passiveOnly"
                  checked={passiveOnly}
                  onChange={(event) => setPassiveOnly(event.target.checked)}
                  disabled={submitting}
                  required
                  className={checkboxClass}
                />
                <span>
                  I understand this audit is <strong className={emphasisTextClass}>passive only</strong>:
                  it uses public sources and normal requests, and never exploits, logs in, submits forms, guesses credentials,
                  sends payloads, brute-forces or scans ports.
                </span>
              </label>
              <label className={checkboxLabelClass}>
                <input
                  type="checkbox"
                  name="noLegalAdvice"
                  checked={noLegalAdvice}
                  onChange={(event) => setNoLegalAdvice(event.target.checked)}
                  disabled={submitting}
                  required
                  className={checkboxClass}
                />
                <span>
                  I understand findings are <strong className={emphasisTextClass}>automated observations, not legal advice</strong>{' '}
                  or a statement of compliance, and that some items need human verification.
                </span>
              </label>
            </fieldset>

            <div className="flex flex-wrap items-center gap-4">
              <button type="submit" className={primaryButton} disabled={submitting}>
                {submitting ? 'Creating audit…' : 'Create audit and continue'}
              </button>
              <p className={helperTextClass}>Step 2 asks you to prove control of the domain.</p>
            </div>
          </form>
        </section>
      ) : null}

      {audit && challenge && audit.status === 'awaiting_verification' ? (
        <section aria-labelledby="step2-heading" className={cardClass}>
          <h2 id="step2-heading" ref={stepHeadingRef} tabIndex={-1} className={`${stepHeadingClass} ${headingFocusClass}`}>
            Step 2: prove you control {audit.domain}
          </h2>
          <p className={`mt-2 max-w-2xl ${helperTextClass}`}>
            Choose one method below, publish the value, then select <strong className="font-semibold">Verify ownership</strong>.
            The value is valid until {formatUtc(challenge.expiresAt)}. Keep the audit ID to check the report later.
          </p>

          <div className="mt-4">
            <CopyRow label="Audit ID" value={audit.id} copied={copied} onCopy={copyText} labelText="Audit ID" />
          </div>

          <fieldset className="mt-6">
            <legend className="text-sm font-semibold">Verification method</legend>
            <div className="mt-2 grid gap-3 sm:grid-cols-2">
              {(
                [
                  {
                    value: 'dns_txt' as const,
                    title: 'DNS TXT record',
                    description: 'Add one TXT record to the DNS zone of the domain.',
                  },
                  {
                    value: 'well_known_file' as const,
                    title: 'File on the website',
                    description: 'Publish a plain text file under /.well-known/ on the domain.',
                  },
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
                    name="verification-method"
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
                    <span className={`mt-0.5 block ${helperTextClass}`}>{option.description}</span>
                  </span>
                </label>
              ))}
            </div>
          </fieldset>

          <div className="mt-6 rounded-2xl border border-white/90 bg-white/65 p-4 shadow-[inset_0_1px_0_rgba(255,255,255,0.95),0_16px_30px_-26px_rgba(20,57,102,0.4)] sm:p-5">
            {method === 'dns_txt' ? (
              <div>
                <h3 className={subheadingClass}>Publish a DNS TXT record</h3>
                <ol className="mt-3 space-y-4 text-sm">
                  <li>
                    <CopyRow
                      label="DNS record host"
                      value={challenge.challengeHost}
                      copied={copied}
                      onCopy={copyText}
                      labelText="1. Create a TXT record with this host name:"
                    />
                  </li>
                  <li>
                    <CopyRow
                      label="DNS record value"
                      value={challenge.recordValue}
                      copied={copied}
                      onCopy={copyText}
                      labelText="2. Set the value to exactly this text:"
                    />
                  </li>
                  <li className="text-slate-700">
                    3. Wait for DNS propagation, then select <strong className="font-semibold">Verify ownership</strong> below.
                    Keep the record in place until verification succeeds.
                  </li>
                </ol>
              </div>
            ) : (
              <div>
                <h3 className={subheadingClass}>Publish a verification file</h3>
                <ol className="mt-3 space-y-4 text-sm">
                  <li>
                    <CopyRow
                      label="Verification file URL"
                      value={challenge.fileUrl}
                      copied={copied}
                      onCopy={copyText}
                      labelText="1. Create a plain text file that is served over HTTPS at this address:"
                    />
                  </li>
                  <li>
                    <CopyRow
                      label="Verification file content"
                      value={challenge.token}
                      copied={copied}
                      onCopy={copyText}
                      labelText="2. The file must return HTTP 200 with exactly this content (surrounding whitespace is ignored):"
                    />
                  </li>
                  <li className="text-slate-700">
                    3. Select <strong className="font-semibold">Verify ownership</strong> below. You can remove the file after
                    verification succeeds.
                  </li>
                </ol>
              </div>
            )}
          </div>

          {verifyError ? (
            <div role="alert" className={`${alertClass} mt-5`}>
              {verifyError}
            </div>
          ) : null}

          {audit.verification.attempts > 0 ? (
            <p className={`mt-4 ${helperTextClass}`}>
              Failed verification attempts recorded for this token: <strong className="font-semibold">{audit.verification.attempts}</strong>.
              Repeated failures are rate-limited. Generating a new token resets the attempt counter.
            </p>
          ) : null}

          <div className="mt-6 flex flex-wrap items-center gap-3">
            <button type="button" className={primaryButton} onClick={() => void handleVerify()} disabled={verifying || regenerating}>
              {verifying ? 'Checking proof…' : 'Verify ownership'}
            </button>
            <button
              type="button"
              className={secondaryButton}
              onClick={() => void handleRegenerate()}
              disabled={verifying || regenerating}
            >
              {regenerating ? 'Generating…' : 'Generate a new token'}
            </button>
            <span role="status" aria-live="polite" className={helperTextClass}>
              {statusMessage}
            </span>
          </div>
        </section>
      ) : null}

      {audit && (audit.status === 'queued' || audit.status === 'running') ? (
        <section aria-labelledby="step3-heading" className={cardClass} aria-busy="true">
          <h2 id="step3-heading" ref={stepHeadingRef} tabIndex={-1} className={`${stepHeadingClass} ${headingFocusClass}`}>
            Step 3: passive checks in progress
          </h2>
          <div className="mt-4 flex items-start gap-4">
            <span
              aria-hidden="true"
              className="mt-1 h-6 w-6 shrink-0 animate-spin rounded-full border-2 border-slate-300 border-t-emerald-700"
            />
            <div>
              <p role="status" aria-live="polite" className="font-medium">
                {audit.status === 'queued'
                  ? `Ownership verified. The audit for ${audit.domain} is queued and will start shortly.`
                  : `The audit for ${audit.domain} is collecting public observations now.`}
              </p>
              <p className={`mt-2 ${helperTextClass}`}>
                This page updates automatically. You can also leave and return to the{' '}
                <Link href={`/verify?id=${encodeURIComponent(audit.id)}`} className={linkClass}>
                  verify page
                </Link>{' '}
                with the audit ID below once the report is sealed.
              </p>
            </div>
          </div>
          <div className="mt-5">
            <CopyRow label="Audit ID" value={audit.id} copied={copied} onCopy={copyText} labelText="Audit ID" />
          </div>
        </section>
      ) : null}

      {audit && audit.status === 'completed' && audit.seal && audit.score ? (
        <section aria-labelledby="done-heading" className={cardClass}>
          <p className={eyebrowClass}>Sealed report</p>
          <h2 id="done-heading" ref={stepHeadingRef} tabIndex={-1} className={`mt-1 text-2xl font-bold tracking-tight ${headingFocusClass}`}>
            Audit complete for {audit.domain}
          </h2>
          <p className={`mt-2 ${helperTextClass}`}>
            The evidence ledger is sealed with rule version {audit.seal.ruleVersion}. Findings are automated observations, not
            legal conclusions.
          </p>

          <div className="mt-6 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className={statCardClass}>
              <p className={metaLabelClass}>Overall score</p>
              <p className="mt-1 text-3xl font-extrabold">
                {audit.score.overall}
                <span className="text-base font-medium text-slate-500">/100</span>
              </p>
              <p className="mt-1 text-sm font-semibold">Grade {audit.score.grade}</p>
            </div>
            <div className={statCardClass}>
              <p className={metaLabelClass}>Findings</p>
              <p className="mt-1 text-3xl font-extrabold">{audit.findings?.length ?? 0}</p>
              <p className={`mt-1 ${helperTextClass}`}>Across M1 checks</p>
            </div>
            <div className={statCardClass}>
              <p className={metaLabelClass}>Evidence entries</p>
              <p className="mt-1 text-3xl font-extrabold">{audit.seal.entryCount}</p>
              <p className={`mt-1 ${helperTextClass}`}>Hash-chained and sealed</p>
            </div>
            <div className={statCardClass}>
              <p className={metaLabelClass}>Rule version</p>
              <p className="mt-2 break-words text-base font-bold">{audit.seal.ruleVersion}</p>
              <p className={`mt-1 ${helperTextClass}`}>Sealed {formatUtc(audit.seal.sealedAt)}</p>
            </div>
          </div>

          <div className="mt-6">
            <h3 className={subheadingClass}>Top findings</h3>
            {(audit.findings ?? []).length === 0 ? (
              <p className={`mt-2 ${bodyTextClass}`}>
                No findings were observed by the automated rules in scope. The report still lists what it cannot see and the
                status of each source.
              </p>
            ) : (
              <ul className="mt-3 space-y-3">
                {[...(audit.findings ?? [])]
                  .sort(
                    (a, b) =>
                      SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) || a.ruleId.localeCompare(b.ruleId),
                  )
                  .slice(0, 5)
                  .map((finding: FindingView) => (
                    <li
                      key={finding.id}
                      className={findingCardClass}
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <span className={`${badgeClass} ${severityStyles[finding.severity]}`}>{finding.severity}</span>
                        <h4 className="text-sm font-bold">{finding.title}</h4>
                      </div>
                      <p className={`mt-2 ${bodyTextClass}`}>{finding.message}</p>
                      <p className={detailNoteClass}>
                        Rule <code className="font-mono">{finding.ruleId}</code> · Confidence {finding.confidence} ·{' '}
                        {finding.needsHumanVerification ? 'Needs human verification' : 'Automated observation'}
                      </p>
                    </li>
                  ))}
              </ul>
            )}
            {(audit.findings?.length ?? 0) > 5 ? (
              <p className={`mt-3 ${helperTextClass}`}>
                Showing the 5 highest-severity findings of {audit.findings?.length}. The full list and remediation text are in the
                report.
              </p>
            ) : null}
          </div>

          <div className="mt-6">
            <p className="text-sm font-semibold">Ledger head hash (SHA-256)</p>
            <code className={`${codeBlockClass} mt-1.5 break-all`}>{audit.seal.headHash}</code>
          </div>

          <div className="mt-6 flex flex-wrap gap-3">
            <a href={`/report/${encodeURIComponent(audit.id)}`} className={primaryButton}>
              Open HTML report
            </a>
            <a href={`/api/audits/${encodeURIComponent(audit.id)}/export.json`} className={secondaryButton}>
              Download JSON export
            </a>
            <Link href={`/verify?id=${encodeURIComponent(audit.id)}`} className={secondaryButton}>
              Verify this report
            </Link>
          </div>
          <p className={`mt-3 ${helperTextClass}`}>
            Report links are tied to this audit ID. Anyone can verify the report without an account.
          </p>
          <button type="button" onClick={resetForm} className={`${linkClass} mt-6 inline-block text-sm`}>
            Run another audit
          </button>
        </section>
      ) : null}

      {audit && audit.status === 'failed' ? (
        <section aria-labelledby="failed-heading" className={cardClass}>
          <h2 id="failed-heading" ref={stepHeadingRef} tabIndex={-1} className={`${stepHeadingClass} ${headingFocusClass}`}>
            Audit did not complete
          </h2>
          <div role="alert" className={`${alertClass} mt-4`}>
            {audit.failureReason ?? 'The audit could not be completed because of an internal error.'}
          </div>
          <p className={`mt-4 ${helperTextClass}`}>
            No report was produced and no seal was issued for audit <code className="break-all font-mono">{audit.id}</code>.
            Start a new audit to try again.
          </p>
          <button type="button" className={`${primaryButton} mt-5`} onClick={resetForm}>
            Start a new audit
          </button>
        </section>
      ) : null}
    </div>
  );
}
