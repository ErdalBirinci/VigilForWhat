'use client';

import { usePathname } from 'next/navigation';

export default function LanguageSwitch({
  locale,
  label,
  englishLabel,
  turkishLabel,
}: {
  locale: 'en' | 'tr';
  label: string;
  englishLabel: string;
  turkishLabel: string;
}) {
  const pathname = usePathname() || '/';
  const target = locale === 'tr' ? 'en' : 'tr';
  const text = target === 'tr' ? turkishLabel : englishLabel;
  const fallbackHref = `/locale?lang=${target}&next=${encodeURIComponent(pathname)}`;

  return (
    <a
      href={fallbackHref}
      aria-label={`${label}: ${text}`}
      className="inline-flex items-center rounded-lg border border-white/90 bg-white/70 px-2 py-1.5 text-xs font-extrabold text-slate-700 shadow-[inset_0_1px_0_#fff] transition-colors hover:border-teal-200 hover:text-teal-800"
      onClick={(event) => {
        event.preventDefault();
        const next = `${window.location.pathname}${window.location.search}`;
        window.location.assign(`/locale?lang=${target}&next=${encodeURIComponent(next)}`);
      }}
    >
      {text}
    </a>
  );
}
