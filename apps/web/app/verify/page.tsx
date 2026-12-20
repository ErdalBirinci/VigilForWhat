import type { Metadata } from 'next';
import VerifyForm from './VerifyForm';
import { CheckIcon } from '../../components/Icons';
import { cardClass, eyebrowClass } from '../../lib/styles';

export const metadata: Metadata = {
  title: 'Verify a report',
  description: 'Recompute the hash-chained evidence ledger of a VigilForWhat report and check the sealed rule version.',
};

const checks = [
  'Each evidence entry still matches its own hash, so any change to a recorded timestamp, digest, artefact or source breaks the entry.',
  'Each entry links to the previous entry hash, starting from the genesis value, so entries cannot be reordered or removed unnoticed.',
  'The final entry hash equals the sealed head hash and the entry count equals the sealed count.',
  'Every entry, and the report itself, carries the same rule version as the seal.',
];

export default async function VerifyPage({
  searchParams,
}: {
  searchParams: Promise<{ id?: string | string[] }>;
}) {
  const params = await searchParams;
  const rawId = params.id;
  const initialId = Array.isArray(rawId) ? (rawId[0] ?? '') : (rawId ?? '');

  return (
    <div className="space-y-8">
      <header className="page-hero">
        <p className={eyebrowClass}>Public verification</p>
        <h1 className="page-title mt-4">Verify a VigilForWhat report</h1>
        <p className="page-lead mt-4">
          Paste the audit ID printed on a report. This page recomputes every SHA-256 hash in the evidence chain and compares the
          result with the sealed head hash, entry count and rule version.
        </p>
      </header>
      <VerifyForm initialId={initialId} />
      <section aria-labelledby="how-verify-heading" className={`${cardClass} text-sm leading-relaxed text-slate-700`}>
        <h2 id="how-verify-heading" className="text-lg font-extrabold tracking-tight text-slate-900">
          What this page checks
        </h2>
        <ul className="mt-4 space-y-3">
          {checks.map((item) => (
            <li key={item} className="flex gap-2.5">
              <span className="feature-tick">
                <CheckIcon className="h-3 w-3" />
              </span>
              <span>{item}</span>
            </li>
          ))}
        </ul>
        <p className="mt-5 rounded-2xl border border-white/90 bg-white/65 p-4 shadow-[inset_0_1px_0_rgba(255,255,255,0.95)]">
          Verification is public and read-only. It shows ledger metadata only, not the findings or raw evidence artefacts. An audit
          that has not completed is not sealed and therefore cannot verify as valid.
        </p>
      </section>
    </div>
  );
}
