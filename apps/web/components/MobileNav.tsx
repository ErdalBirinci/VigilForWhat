'use client';

import { useEffect, useRef, useState } from 'react';
import { usePathname } from 'next/navigation';
import LanguageSwitch from './LanguageSwitch';

export interface MobileNavItem {
  href: string;
  label: string;
}

export default function MobileNav({
  items,
  ctaLabel,
  openMenuLabel,
  closeMenuLabel,
  locale,
  languageLabel,
  englishLabel,
  turkishLabel,
}: {
  items: MobileNavItem[];
  ctaLabel: string;
  openMenuLabel: string;
  closeMenuLabel: string;
  locale: 'en' | 'tr';
  languageLabel: string;
  englishLabel: string;
  turkishLabel: string;
}) {
  const [open, setOpen] = useState(false);
  const pathname = usePathname();
  const rootRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    setOpen(false);
  }, [pathname]);

  useEffect(() => {
    if (!open) return;
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') setOpen(false);
    }
    function onPointerDown(event: PointerEvent) {
      const target = event.target as Node | null;
      if (rootRef.current && target && !rootRef.current.contains(target)) setOpen(false);
    }
    document.addEventListener('keydown', onKeyDown);
    document.addEventListener('pointerdown', onPointerDown);
    return () => {
      document.removeEventListener('keydown', onKeyDown);
      document.removeEventListener('pointerdown', onPointerDown);
    };
  }, [open]);

  return (
    <div ref={rootRef} className="relative md:hidden">
      <button
        type="button"
        aria-expanded={open}
        aria-controls="mobile-nav-panel"
        aria-label={open ? closeMenuLabel : openMenuLabel}
        onClick={() => setOpen((value) => !value)}
        className="inline-flex h-10 w-10 items-center justify-center rounded-xl border border-white/90 bg-white/75 text-slate-700 shadow-[inset_0_1px_0_#fff,0_8px_16px_-12px_rgba(20,57,102,0.45)] transition-colors hover:border-teal-200 hover:text-teal-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-600"
      >
        {open ? (
          <svg viewBox="0 0 24 24" className="h-5 w-5" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" aria-hidden="true">
            <path d="M6 6l12 12M18 6L6 18" />
          </svg>
        ) : (
          <svg viewBox="0 0 24 24" className="h-5 w-5" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" aria-hidden="true">
            <path d="M4 7h16M4 12h16M4 17h16" />
          </svg>
        )}
      </button>

      {open ? (
        <div
          id="mobile-nav-panel"
          className="absolute right-0 top-full z-50 mt-2 w-64 max-w-[calc(100vw-2rem)] rounded-2xl border border-slate-200/80 bg-white p-3 shadow-[inset_0_1px_0_#fff,0_26px_48px_-24px_rgba(20,57,102,0.45)]"
        >
          <ul className="flex flex-col gap-0.5">
            {items.map((item) => (
              <li key={item.href}>
                <a
                  href={item.href}
                  onClick={() => setOpen(false)}
                  className="flex w-full items-center rounded-xl px-3 py-2.5 text-sm font-bold text-slate-700 transition-colors hover:bg-teal-50 hover:text-teal-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-600"
                >
                  {item.label}
                </a>
              </li>
            ))}
            <li className="mt-2">
              <a
                href="/audit"
                onClick={() => setOpen(false)}
                className="btn-3d w-full px-4 py-2.5 text-sm focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-600"
              >
                {ctaLabel}
              </a>
            </li>
          </ul>
          <div className="mt-2 flex items-center justify-between gap-3 border-t border-slate-200/80 px-1 pt-2.5">
            <span className="text-xs font-extrabold uppercase tracking-[0.12em] text-slate-500">{languageLabel}</span>
            <LanguageSwitch locale={locale} label={languageLabel} englishLabel={englishLabel} turkishLabel={turkishLabel} />
          </div>
        </div>
      ) : null}
    </div>
  );
}
