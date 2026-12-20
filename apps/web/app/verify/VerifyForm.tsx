'use client';

import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { formatUtc } from '../../lib/format';
import { alertClass, cardClass, codeBlockClass, eyebrowClass, inputClass, primaryButton } from '../../lib/styles';
import type { ApiErrorBody, VerifyResult } from '../../lib/types';

const detailLabelClass = 'text-xs font-bold uppercase tracking-wider text-slate-500';
const helperTextClass = 'text-sm text-slate-600';
const detailNoteClass = 'text-xs text-slate-500';
const bannerShellClass = 'rounded-2xl border px-4 py-3.5';
const validBannerClass = `${bannerShellClass} border-emerald-300/80 bg-gradient-to-br from-emerald-50 to-teal-50 text-emerald-950 shadow-[inset_0_1px_0_#fff,0_16px_28px_-22px_rgba(5,150,105,0.45)]`;
const unsealedBannerClass = `${bannerShellClass} border-amber-300/80 bg-gradient-to-br from-amber-50 to-orange-50 text-amber-950 shadow-[inset_0_1px_0_#fff,0_16px_28px_-22px_rgba(180,83,9,0.4)]`;

function YesNo({ value }: { value: boolean }) {
  return (
    <span className={`font-semibold ${value ? 'text-emerald-800' : 'text-red-700'}`}>
      {value ? 'Yes' : 'No'}
    </span>
  );
}

export default function VerifyForm({ initialId }: { initialId?: string }) {
  const [auditId, setAuditId] = useState(initialId ?? '');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<VerifyResult | null>(null);

  const check = useCallback(async (rawId: string) => {
    const id = rawId.trim();
    if (!id) {
      setResult(null);
      setError('Enter an audit ID to verify.');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const response = await fetch(`/api/verify/${encodeURIComponent(id)}`, {
        cache: 'no-store',
        headers: { accept: 'application/json' },
      });
      const payload = (await response.json().catch(() => null)) as (VerifyResult & ApiErrorBody) | null;
      if (!response.ok || !payload || typeof payload.valid !== 'boolean') {
        setResult(null);
        if (response.status === 404) {
          setError('No audit was found with that ID. Check the ID from the report and try again.');
        } else {
          setError(payload?.error?.message ?? 'The verification could not be completed. Check the audit ID and try again.');
        }
        return;
      }
      setResult(payload);
    } catch {
      setResult(null);
      setError('The audit service could not be reached. Check your connection and try again.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (initialId && initialId.trim()) void check(initialId);
  }, [initialId, check]);

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void check(auditId);
  }

  const statusBanner = result
    ? result.valid
      ? {
          className: validBannerClass,
          title: 'Valid',
          text: 'The stored ledger matches its seal, the entry count and the rule version in the report.',
        }
      : result.sealed
        ? {
            className: alertClass,
            title: 'Not valid',
            text: 'The ledger does not match its seal. One or more recorded values, entries or rule versions were changed, or the seal is inconsistent.',
          }
        : {
            className: unsealedBannerClass,
            title: 'Not sealed yet',
            text: 'This audit has not completed and sealed its ledger, so it cannot verify as valid. Try again after the audit completes.',
          }
    : null;

  return (
    <div className="space-y-6">
      <section className={cardClass} aria-labelledby="verify-form-heading">
        <h2 id="verify-form-heading" className="text-xl font-bold tracking-tight">
          Enter an audit ID
        </h2>
        <form className="mt-4 space-y-4" onSubmit={handleSubmit} aria-busy={loading} noValidate>
          <div>
            <label htmlFor="audit-id" className="block text-sm font-semibold">
              Audit ID
            </label>
            <input
              id="audit-id"
              name="auditId"
              type="text"
              inputMode="text"
              autoComplete="off"
              spellCheck={false}
              maxLength={64}
              placeholder="123e4567-e89b-12d3-a456-426614174000"
              value={auditId}
              onChange={(event) => setAuditId(event.target.value)}
              disabled={loading}
              aria-describedby="audit-id-help"
              className={`${inputClass} font-mono`}
            />
            <p id="audit-id-help" className={`mt-1.5 ${helperTextClass}`}>
              The audit ID is printed in the report header and footer. It looks like a UUID.
            </p>
          </div>
          <button type="submit" className={primaryButton} disabled={loading}>
            {loading ? 'Recomputing the ledger…' : 'Verify report'}
          </button>
        </form>
      </section>

      {error ? (
        <div role="alert" className={alertClass}>
          {error}
        </div>
      ) : null}

      <div aria-live="polite">
        {result && statusBanner ? (
          <section className={cardClass} aria-labelledby="verify-result-heading">
            <p className={eyebrowClass}>Verification result</p>
            <h2 id="verify-result-heading" className="mt-1 text-xl font-bold tracking-tight">
              {result.domain}
            </h2>
            <div className={`mt-4 ${statusBanner.className}`} role="status">
              <p className="font-bold">{statusBanner.title}</p>
              <p className="mt-1 text-sm">{statusBanner.text}</p>
            </div>

            <dl className="mt-5 grid gap-x-8 gap-y-4 text-sm sm:grid-cols-2">
              <div>
                <dt className={detailLabelClass}>Audit ID</dt>
                <dd className="mt-1 break-all font-mono">{result.auditId}</dd>
              </div>
              <div>
                <dt className={detailLabelClass}>Sealed</dt>
                <dd className="mt-1">
                  <YesNo value={result.sealed} />
                </dd>
              </div>
              <div>
                <dt className={detailLabelClass}>Sealed rule version</dt>
                <dd className="mt-1 break-words font-mono">{result.ruleVersion ?? 'Not sealed'}</dd>
              </div>
              <div>
                <dt className={detailLabelClass}>Rule version on the report</dt>
                <dd className="mt-1 break-words font-mono">{result.reportRuleVersion}</dd>
              </div>
              <div>
                <dt className={detailLabelClass}>Rule version matches</dt>
                <dd className="mt-1">
                  <YesNo value={result.ruleVersionMatches} />
                </dd>
              </div>
              <div>
                <dt className={detailLabelClass}>Entries checked / sealed</dt>
                <dd className="mt-1">
                  {result.entryCount} checked / {result.sealedEntryCount === null ? 'not sealed' : result.sealedEntryCount} sealed
                </dd>
              </div>
              <div>
                <dt className={detailLabelClass}>Sealed at</dt>
                <dd className="mt-1">{formatUtc(result.sealedAt)}</dd>
              </div>
              <div>
                <dt className={detailLabelClass}>Checked at</dt>
                <dd className="mt-1">{formatUtc(result.checkedAt)}</dd>
              </div>
              <div className="sm:col-span-2">
                <dt className={detailLabelClass}>Hash algorithm</dt>
                <dd className="mt-1 font-mono">{result.algorithm}</dd>
              </div>
            </dl>

            <div className="mt-5 space-y-4">
              <div>
                <p className="text-sm font-semibold">Sealed head hash</p>
                <code className={`${codeBlockClass} mt-1.5 break-all`}>{result.headHash ?? 'None (not sealed)'}</code>
              </div>
              <div>
                <p className="text-sm font-semibold">Hash of the last stored entry (computed)</p>
                <code className={`${codeBlockClass} mt-1.5 break-all`}>{result.computedHead}</code>
              </div>
            </div>

            {result.errors.length > 0 ? (
              <div className="mt-5">
                <h3 className="text-sm font-semibold">Problems found</h3>
                <ul className="mt-2 list-disc space-y-1 pl-5 text-sm text-red-800">
                  {result.errors.map((message, index) => (
                    <li key={`${index}-${message}`}>{message}</li>
                  ))}
                </ul>
              </div>
            ) : null}

            <p className={`mt-5 ${detailNoteClass}`}>
              Verification reads metadata only. It does not prove that the observations are correct; it proves that the sealed
              record has not changed since sealing.
            </p>
          </section>
        ) : null}
      </div>
    </div>
  );
}
