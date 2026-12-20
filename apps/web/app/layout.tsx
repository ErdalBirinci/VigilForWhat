import type { Metadata, Viewport } from 'next';
import Link from 'next/link';
import type { ReactNode } from 'react';
import LanguageSwitch from '../components/LanguageSwitch';
import LogoMark from '../components/LogoMark';
import MobileNav from '../components/MobileNav';
import { getRequestLocale } from '../lib/i18n';
import { createTranslator } from '@vigil/i18n';
import './globals.css';

export const metadata: Metadata = {
  title: {
    default: 'VigilForWhat — Passive outside-in audits',
    template: '%s · VigilForWhat',
  },
  description:
    'Passive, outside-in security audits from public sources, with findings sealed in a tamper-evident evidence ledger you can verify.',
};

export const viewport: Viewport = {
  width: 'device-width',
  initialScale: 1,
  colorScheme: 'light',
  themeColor: '#f4f8ff',
};

const legalLinks = [
  { slug: 'privacy', key: 'footer.linkPrivacy' },
  { slug: 'cookies', key: 'footer.linkCookies' },
  { slug: 'terms', key: 'footer.linkTerms' },
  { slug: 'imprint', key: 'footer.linkImprint' },
  { slug: 'acceptable-use', key: 'footer.linkAup' },
  { slug: 'accessibility', key: 'footer.linkAccessibility' },
  { slug: 'compliance-register', key: 'footer.linkRegister' },
] as const;

export default async function RootLayout({ children }: { children: ReactNode }) {
  const locale = await getRequestLocale();
  const { t } = createTranslator(locale);
  const mobileNavItems = [
    { href: '/audit', label: t('nav.audit') },
    { href: '/mini', label: t('nav.mini') },
    { href: '/verify', label: t('nav.verify') },
    { href: '/billing', label: t('nav.pricing') },
    { href: '/opt-out', label: t('nav.optOut') },
  ];

  return (
    <html lang={locale} className="light">
      <body className="relative flex min-h-screen flex-col text-slate-900 antialiased">
        <div className="site-backdrop" aria-hidden="true">
          <span className="aurora aurora-1" />
          <span className="aurora aurora-2" />
          <span className="aurora aurora-3" />
        </div>

        <a
          href="#main"
          className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-[60] focus:rounded-xl focus:bg-teal-700 focus:px-4 focus:py-2 focus:font-bold focus:text-white"
        >
          {t('common.skipToContent')}
        </a>

        <header className="sticky top-0 z-40 px-4 pt-4 sm:px-6">
          <div className="glass-nav mx-auto flex max-w-6xl items-center justify-between gap-2 rounded-2xl px-3.5 py-2.5 sm:px-5">
            <Link
              href="/"
              className="group inline-flex items-center gap-2.5 rounded-xl focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-teal-600"
            >
              <LogoMark />
              <span className="flex flex-col leading-none">
                <span className="text-base font-extrabold tracking-tight text-slate-900 sm:text-[1.05rem]">VigilForWhat</span>
                <span className="mt-1 hidden text-[9px] font-extrabold uppercase tracking-[0.18em] text-slate-500 sm:block">
                  {t('common.tagline')}
                </span>
              </span>
            </Link>

            <nav aria-label="Main navigation" className="flex items-center">
              <ul className="hidden items-center gap-0.5 md:flex md:gap-1">
                <li>
                  <Link href="/audit" className="nav-link">
                    {t('nav.audit')}
                  </Link>
                </li>
                <li>
                  <Link href="/mini" className="nav-link">
                    {t('nav.mini')}
                  </Link>
                </li>
                <li>
                  <Link href="/verify" className="nav-link">
                    {t('nav.verify')}
                  </Link>
                </li>
                <li>
                  <Link href="/billing" className="nav-link">
                    {t('nav.pricing')}
                  </Link>
                </li>
                <li>
                  <a href="/opt-out" className="nav-link">
                    {t('nav.optOut')}
                  </a>
                </li>
                <li className="ml-1 hidden lg:block">
                  <Link href="/audit" className="btn-3d px-4 py-2.5 text-sm">
                    {t('nav.startAudit')}
                  </Link>
                </li>
                <li className="ml-0.5 flex items-center gap-1 border-l border-slate-200/80 pl-1.5 sm:ml-1 sm:pl-2">
                  <LanguageSwitch
                    locale={locale}
                    label={t('common.language')}
                    englishLabel={t('common.english')}
                    turkishLabel={t('common.turkish')}
                  />
                </li>
              </ul>
              <MobileNav
                items={mobileNavItems}
                ctaLabel={t('nav.startAudit')}
                openMenuLabel={t('nav.openMenu')}
                closeMenuLabel={t('nav.closeMenu')}
                locale={locale}
                languageLabel={t('common.language')}
                englishLabel={t('common.english')}
                turkishLabel={t('common.turkish')}
              />
            </nav>
          </div>
        </header>

        <main id="main" className="relative z-10 mx-auto w-full max-w-6xl flex-1 overflow-x-clip px-4 pb-20 pt-10 sm:px-6 sm:pt-16">
          {children}
        </main>

        <footer className="relative z-10 px-4 pb-8 sm:px-6">
          <div className="glass-card mx-auto grid max-w-6xl gap-7 px-6 py-8 sm:grid-cols-2 sm:px-9 lg:grid-cols-[1.35fr_0.7fr_0.7fr_1fr]">
            <div>
              <Link href="/" className="group inline-flex items-center gap-2.5">
                <LogoMark className="scale-90" />
                <span className="text-base font-extrabold tracking-tight text-slate-900">VigilForWhat</span>
              </Link>
              <p className="mt-3 max-w-md text-sm leading-relaxed text-slate-600">{t('footer.disclaimer')}</p>
            </div>

            <div>
              <p className="text-[11px] font-extrabold uppercase tracking-[0.16em] text-slate-500">{t('footer.product')}</p>
              <ul className="mt-3 space-y-2">
                <li>
                  <Link className="footer-link" href="/mini">
                    {t('footer.linkMini')}
                  </Link>
                </li>
                <li>
                  <Link className="footer-link" href="/audit">
                    {t('footer.linkAudit')}
                  </Link>
                </li>
                <li>
                  <Link className="footer-link" href="/billing">
                    {t('footer.linkPricing')}
                  </Link>
                </li>
                <li>
                  <Link className="footer-link" href="/verify">
                    {t('footer.linkVerify')}
                  </Link>
                </li>
                <li>
                  <a className="footer-link" href="/opt-out">
                    {t('footer.linkOptOut')}
                  </a>
                </li>
              </ul>
            </div>

            <div>
              <p className="text-[11px] font-extrabold uppercase tracking-[0.16em] text-slate-500">{t('footer.trust')}</p>
              <ul className="mt-3 space-y-2">
                <li>
                  <Link className="footer-link" href="/#safety">
                    {t('footer.linkSafety')}
                  </Link>
                </li>
                <li>
                  <Link className="footer-link" href="/#scope">
                    {t('footer.linkScope')}
                  </Link>
                </li>
                <li>
                  <Link className="footer-link" href="/#how">
                    {t('footer.linkHow')}
                  </Link>
                </li>
              </ul>
            </div>

            <div>
              <p className="text-[11px] font-extrabold uppercase tracking-[0.16em] text-slate-500">{t('footer.legal')}</p>
              <ul className="mt-3 grid grid-cols-2 gap-x-3 gap-y-2 sm:grid-cols-1 lg:grid-cols-2">
                {legalLinks.map((link) => (
                  <li key={link.slug}>
                    <Link className="footer-link" href={`/legal/${link.slug}`}>
                      {t(link.key)}
                    </Link>
                  </li>
                ))}
              </ul>
            </div>

            <p className="border-t border-slate-200/70 pt-4 text-xs leading-relaxed text-slate-500 sm:col-span-2 lg:col-span-4">
              {t('footer.phaseNote')}
            </p>
          </div>
        </footer>
      </body>
    </html>
  );
}
