import Link from 'next/link';
import HeroScene from '../components/HeroScene';
import {
  ArrowRightIcon,
  CheckIcon,
  EyeIcon,
  GlobeIcon,
  LedgerIcon,
  LockIcon,
  MailIcon,
  ShieldIcon,
  SparkIcon,
} from '../components/Icons';
import { cardClass, eyebrowClass, linkClass, primaryButton, secondaryButton } from '../lib/styles';
import { getTranslator } from '../lib/i18n';

export default async function HomePage() {
  const { t } = await getTranslator();

  const checks = [
    {
      icon: MailIcon,
      tone: 'icon-teal',
      title: t('landing.check1Title'),
      items: [t('landing.check1Item1'), t('landing.check1Item2'), t('landing.check1Item3'), t('landing.check1Item4')],
    },
    {
      icon: GlobeIcon,
      tone: 'icon-sky',
      title: t('landing.check2Title'),
      items: [t('landing.check2Item1'), t('landing.check2Item2'), t('landing.check2Item3'), t('landing.check2Item4')],
    },
    {
      icon: LockIcon,
      tone: 'icon-violet',
      title: t('landing.check3Title'),
      items: [t('landing.check3Item1'), t('landing.check3Item2'), t('landing.check3Item3')],
    },
    {
      icon: LedgerIcon,
      tone: 'icon-amber',
      title: t('landing.check4Title'),
      items: [t('landing.check4Item1'), t('landing.check4Item2'), t('landing.check4Item3'), t('landing.check4Item4')],
    },
  ];

  const steps = [1, 2, 3, 4].map((index) => ({
    title: t(`landing.step${index}Title`),
    body: t(`landing.step${index}Body`),
  }));

  const safetyRules = [1, 2, 3, 4, 5, 6].map((index) => ({
    title: t(`landing.safety${index}Title`),
    body: t(`landing.safety${index}Body`),
  }));

  const notVisible = [1, 2, 3, 4].map((index) => t(`landing.notVisible${index}`));
  const later = [1, 2, 3, 4].map((index) => t(`landing.later${index}`));

  return (
    <div className="space-y-24 sm:space-y-28">
      <section aria-labelledby="hero-heading" className="grid items-center gap-8 lg:grid-cols-[1.04fr_0.96fr] lg:gap-4">
        <div className="relative z-10">
          <p className={`${eyebrowClass} rise`}>
            <span className="status-dot" aria-hidden="true" />
            {t('landing.eyebrow')}
          </p>
          <h1
            id="hero-heading"
            className="rise rise-delay-1 mt-5 text-[2.6rem] font-black leading-[1.03] tracking-[-0.04em] text-slate-950 sm:text-6xl xl:text-[4.1rem]"
          >
            {t('landing.titleBefore')}
            <span className="text-gradient">{t('landing.titleHighlight')}</span>
            {t('landing.titleAfter')}
          </h1>
          <p className="rise rise-delay-2 mt-6 max-w-xl text-lg leading-relaxed text-slate-600">{t('landing.lead')}</p>
          <div className="rise rise-delay-3 mt-8 flex flex-wrap items-center gap-3">
            <Link href="/audit" className={primaryButton}>
              {t('landing.ctaPrimary')}
              <ArrowRightIcon className="h-4 w-4" />
            </Link>
            <Link href="/mini" className={secondaryButton}>
              {t('landing.ctaSecondary')}
            </Link>
          </div>
          <ul className="rise rise-delay-3 mt-7 flex flex-wrap gap-x-6 gap-y-3 text-sm font-semibold text-slate-600">
            {[t('landing.trust1'), t('landing.trust2'), t('landing.trust3')].map((item) => (
              <li key={item} className="flex items-center gap-2">
                <span className="feature-tick">
                  <CheckIcon className="h-3 w-3" />
                </span>
                {item}
              </li>
            ))}
          </ul>
        </div>

        <div className="relative">
          <HeroScene />
        </div>
      </section>

      <section aria-label={t('landing.checksEyebrow')} className="grid gap-4 sm:grid-cols-3">
        <div className={`${cardClass} card-lift px-6 py-6`}>
          <p className="text-3xl font-black tracking-tight text-slate-950">
            {t('landing.stat1Value')} <span className="text-gradient text-xl font-extrabold">{t('landing.stat1Accent')}</span>
          </p>
          <p className="mt-2 text-sm font-medium text-slate-600">{t('landing.stat1Body')}</p>
        </div>
        <div className={`${cardClass} card-lift px-6 py-6`}>
          <p className="text-3xl font-black tracking-tight text-slate-950">
            {t('landing.stat2Value')} <span className="text-gradient text-xl font-extrabold">{t('landing.stat2Accent')}</span>
          </p>
          <p className="mt-2 text-sm font-medium text-slate-600">{t('landing.stat2Body')}</p>
        </div>
        <div className={`${cardClass} card-lift px-6 py-6`}>
          <p className="text-gradient text-[1.7rem] font-black leading-tight tracking-tight">{t('landing.stat3Value')}</p>
          <p className="mt-2 text-sm font-medium text-slate-600">{t('landing.stat3Body')}</p>
        </div>
      </section>

      <section aria-labelledby="m1-heading" id="checks" className="scroll-mt-28">
        <div className="flex flex-col gap-5 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <p className={eyebrowClass}>{t('landing.checksEyebrow')}</p>
            <h2 id="m1-heading" className="mt-4 max-w-2xl text-3xl font-extrabold tracking-tight text-slate-950 sm:text-4xl">
              {t('landing.checksTitle')}
            </h2>
          </div>
          <p className="max-w-md text-sm leading-relaxed text-slate-600 sm:text-right">{t('landing.checksLead')}</p>
        </div>

        <div className="mt-9 grid gap-5 md:grid-cols-2">
          {checks.map(({ icon: Icon, tone, title, items }, index) => (
            <article key={title} className={`${cardClass} card-lift`}>
              <div className="flex items-center justify-between gap-4">
                <span className={`icon-tile ${tone}`}>
                  <Icon className="h-6 w-6" />
                </span>
                <span className="text-xs font-extrabold uppercase tracking-[0.18em] text-slate-400">0{index + 1}</span>
              </div>
              <h3 className="mt-5 text-lg font-extrabold tracking-tight text-slate-900">{title}</h3>
              <ul className="mt-4 space-y-3 text-sm leading-relaxed text-slate-700">
                {items.map((item) => (
                  <li key={item} className="flex gap-2.5">
                    <span className="feature-tick">
                      <CheckIcon className="h-3 w-3" />
                    </span>
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
            </article>
          ))}
        </div>
      </section>

      <section aria-labelledby="how-heading" id="how" className="scroll-mt-28">
        <div className="mx-auto max-w-2xl text-center">
          <p className={eyebrowClass}>{t('landing.howEyebrow')}</p>
          <h2 id="how-heading" className="mt-4 text-3xl font-extrabold tracking-tight text-slate-950 sm:text-4xl">
            {t('landing.howTitle')}
          </h2>
          <p className="mt-4 text-base leading-relaxed text-slate-600">{t('landing.howLead')}</p>
        </div>

        <ol className="mt-10 grid gap-5 md:grid-cols-2 lg:grid-cols-4">
          {steps.map((step, index) => (
            <li key={step.title} className={`${cardClass} card-lift flex flex-col p-6`}>
              <div className="flex items-center gap-3">
                <span className="step-coin">{index + 1}</span>
                <span className="text-[11px] font-extrabold uppercase tracking-[0.16em] text-slate-400">
                  {index + 1} / 4
                </span>
              </div>
              <h3 className="mt-5 text-base font-extrabold leading-snug tracking-tight text-slate-900">{step.title}</h3>
              <p className="mt-2.5 text-sm leading-relaxed text-slate-600">{step.body}</p>
            </li>
          ))}
        </ol>
      </section>

      <section aria-labelledby="safety-heading" id="safety" className={`${cardClass} scroll-mt-28 overflow-hidden`}>
        <div className="grid gap-9 lg:grid-cols-[0.82fr_1.18fr] lg:gap-12">
          <div>
            <span className="icon-tile icon-teal">
              <ShieldIcon className="h-6 w-6" />
            </span>
            <p className={`${eyebrowClass} mt-6`}>{t('landing.safetyEyebrow')}</p>
            <h2 id="safety-heading" className="mt-4 text-3xl font-extrabold tracking-tight text-slate-950">
              {t('landing.safetyTitle')}
            </h2>
            <p className="mt-4 text-base leading-relaxed text-slate-600">{t('landing.safetyLead')}</p>
            <a href="/opt-out" className={`${linkClass} mt-5 inline-flex`}>
              {t('landing.safetyLink')}
            </a>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            {safetyRules.map((rule, index) => (
              <div
                key={rule.title}
                className="rounded-2xl border border-white/90 bg-white/70 p-5 shadow-[inset_0_1px_0_rgba(255,255,255,0.95),0_18px_32px_-26px_rgba(20,57,102,0.38)]"
              >
                <div className="flex items-center gap-2.5">
                  <span className="step-coin h-7 w-7 text-[11px]">{index + 1}</span>
                  <h3 className="text-sm font-extrabold tracking-tight text-slate-900">{rule.title}</h3>
                </div>
                <p className="mt-2.5 text-sm leading-relaxed text-slate-600">{rule.body}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      <section aria-labelledby="limits-heading" id="scope" className="scroll-mt-28">
        <div className="mx-auto max-w-2xl text-center">
          <p className={eyebrowClass}>{t('landing.scopeEyebrow')}</p>
          <h2 id="limits-heading" className="mt-4 text-3xl font-extrabold tracking-tight text-slate-950 sm:text-4xl">
            {t('landing.scopeTitle')}
          </h2>
        </div>

        <div className="mt-10 grid gap-5 md:grid-cols-2">
          <article className={`${cardClass} card-lift`}>
            <span className="icon-tile icon-sky">
              <EyeIcon className="h-6 w-6" />
            </span>
            <h3 className="mt-5 text-lg font-extrabold tracking-tight text-slate-900">{t('landing.notVisibleTitle')}</h3>
            <ul className="mt-4 space-y-3 text-sm leading-relaxed text-slate-700">
              {notVisible.map((item) => (
                <li key={item} className="flex gap-2.5">
                  <span className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-gradient-to-br from-sky-400 to-teal-500 shadow-[0_2px_4px_rgba(13,148,136,0.4)]" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </article>
          <article className={`${cardClass} card-lift`}>
            <span className="icon-tile icon-violet">
              <SparkIcon className="h-6 w-6" />
            </span>
            <h3 className="mt-5 text-lg font-extrabold tracking-tight text-slate-900">{t('landing.laterTitle')}</h3>
            <ul className="mt-4 space-y-3 text-sm leading-relaxed text-slate-700">
              {later.map((item) => (
                <li key={item} className="flex gap-2.5">
                  <span className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-gradient-to-br from-violet-400 to-sky-400 shadow-[0_2px_4px_rgba(109,40,217,0.35)]" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </article>
        </div>
      </section>

      <section aria-labelledby="cta-heading" className="cta-panel px-6 py-12 text-center text-white sm:px-12 sm:py-16">
        <span className="cta-ring cta-ring-one" aria-hidden="true" />
        <span className="cta-ring cta-ring-two" aria-hidden="true" />
        <div className="relative mx-auto max-w-2xl">
          <span className="inline-flex items-center gap-2 rounded-full border border-white/25 bg-white/10 px-3.5 py-1.5 text-[11px] font-extrabold uppercase tracking-[0.16em] text-teal-50 shadow-[inset_0_1px_0_rgba(255,255,255,0.25)]">
            <span className="status-dot" aria-hidden="true" />
            {t('landing.ctaBadge')}
          </span>
          <h2 id="cta-heading" className="mt-5 text-3xl font-extrabold tracking-tight sm:text-4xl">
            {t('landing.ctaTitle')}
          </h2>
          <p className="mx-auto mt-4 max-w-xl text-base leading-relaxed text-teal-50/90">{t('landing.ctaLead')}</p>
          <div className="mt-7 flex flex-wrap justify-center gap-3">
            <Link
              href="/audit"
              className="btn-light focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-white"
            >
              {t('common.startAudit')}
              <ArrowRightIcon className="h-4 w-4" />
            </Link>
            <Link
              href="/mini"
              className="btn-ghost-light focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-white"
            >
              {t('common.startMiniScan')}
            </Link>
          </div>
          <p className="mt-5 text-xs font-medium text-teal-100/80">{t('landing.ctaNote')}</p>
        </div>
      </section>
    </div>
  );
}
