import { ACTIVE_LOCALES, resolveLocale, type ActiveLocale } from '@vigil/i18n';
import { createLegalCatalog, type LegalCatalog } from './catalog';
import {
  LEGAL_PAGE_SLUGS,
  formatPrice,
  retentionAmount,
  type LegalPageSlug,
  type LegalSource,
} from './source';

export type LegalDocumentSlug = LegalPageSlug | 'index';

export interface PageFacts {
  version: string;
  effectiveDate: string;
  processors?: Array<{ id: string; name: string }>;
  retention?: Array<{ id: string; months?: number; years?: number; days?: number }>;
  cookies?: Array<{ id: string; months: number; type: string; party: string }>;
  packs?: Array<{ id: string; credits: number; priceCents: number }>;
  currency?: string;
  accessibility?: { target: string; status: string };
}

export interface LegalDocument {
  slug: LegalDocumentSlug;
  locale: ActiveLocale;
  title: string;
  description: string;
  html: string;
  facts: PageFacts;
}

type SectionSpec = { id: string; extras?: string };

interface RenderContext {
  source: LegalSource;
  locale: ActiveLocale;
  cat: LegalCatalog;
  params: Record<string, string>;
}

const PROCESSOR_FIELDS = ['role', 'location', 'safeguard', 'data'] as const;
const OPERATOR_FIELDS = [
  'name',
  'legalForm',
  'address',
  'email',
  'privacyEmail',
  'securityEmail',
  'abuseEmail',
  'representative',
  'jurisdiction',
  'website',
] as const;

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const e = escapeHtml;

function attrString(attrs: Record<string, string | number>): string {
  const entries = Object.entries(attrs);
  if (entries.length === 0) return '';
  return ` ${entries.map(([key, value]) => `${key}="${e(String(value))}"`).join(' ')}`;
}

function createContext(source: LegalSource, localeInput?: string | null): RenderContext {
  const locale = resolveLocale(localeInput);
  const cat = createLegalCatalog(locale);
  const statusLabel = cat.t(`accessibilityStatus.${source.accessibility.status}`);
  return {
    source,
    locale,
    cat,
    params: {
      operatorName: source.operator.name,
      operatorEmail: source.operator.email,
      privacyEmail: source.operator.privacyEmail,
      securityEmail: source.operator.securityEmail,
      abuseEmail: source.operator.abuseEmail,
      address: source.operator.address,
      website: source.operator.website,
      jurisdiction: source.operator.jurisdiction,
      representative: source.operator.representative,
      version: source.version,
      date: source.effectiveDate,
      currency: source.pricing.currency,
      target: source.accessibility.target,
      status: statusLabel,
    },
  };
}

function periodLabel(cat: LegalCatalog, count: number, unit: 'months' | 'years' | 'days'): string {
  return cat.t(`retention.period.${unit}`, { count });
}

function table(ctx: RenderContext, headers: string[], rows: string[], tableAttrs: Record<string, string | number> = {}): string {
  return `<div class="table-wrap"><table${attrString(tableAttrs)}><thead><tr>${headers
    .map((header) => `<th scope="col">${e(header)}</th>`)
    .join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`;
}

function processorTable(ctx: RenderContext): string {
  const headers = ['id', 'role', 'location', 'safeguard', 'data'].map((key) => ctx.cat.t(`tables.processor.${key}`));
  const rows = ctx.source.processors.map((processor) => {
    const cells = PROCESSOR_FIELDS.map((field) => `<td>${e(ctx.cat.t(`processors.${processor.id}.${field}`))}</td>`).join('');
    return `<tr${attrString({ 'data-vfw-processor': processor.id, 'data-vfw-processor-name': processor.name })}><th scope="row">${e(
      processor.name,
    )}</th>${cells}</tr>`;
  });
  return table(ctx, headers, rows);
}

function retentionTable(ctx: RenderContext): string {
  const headers = ['id', 'period', 'basis'].map((key) => ctx.cat.t(`tables.retention.${key}`));
  const rows = ctx.source.retention.map((entry) => {
    const amount = retentionAmount(entry);
    const period = periodLabel(ctx.cat, amount.count, amount.unit);
    return `<tr${attrString({
      'data-vfw-retention': entry.id,
      [`data-vfw-${amount.unit}`]: amount.count,
    })}><th scope="row">${e(ctx.cat.t(`retention.${entry.id}.name`))}</th><td>${e(period)}</td><td>${e(
      ctx.cat.t(`retention.${entry.id}.basis`),
    )}</td></tr>`;
  });
  return table(ctx, headers, rows);
}

function cookiesTable(ctx: RenderContext): string {
  const headers = ['id', 'purpose', 'duration', 'type', 'party'].map((key) => ctx.cat.t(`tables.cookies.${key}`));
  const rows = ctx.source.cookies.map((cookie) => {
    const duration = periodLabel(ctx.cat, cookie.months, 'months');
    return `<tr${attrString({
      'data-vfw-cookie': cookie.id,
      'data-vfw-cookie-months': cookie.months,
      'data-vfw-cookie-type': cookie.type,
      'data-vfw-cookie-party': cookie.party,
    })}><th scope="row"><code>${e(cookie.id)}</code></th><td>${e(ctx.cat.t(`cookies.${cookie.id}.purpose`))}</td><td>${e(
      duration,
    )}</td><td>${e(ctx.cat.t(`cookies.types.${cookie.type}`))}</td><td>${e(
      ctx.cat.t(`cookies.parties.${cookie.party}`),
    )}</td></tr>`;
  });
  return table(ctx, headers, rows);
}

function packsTable(ctx: RenderContext): string {
  const { source, cat, locale } = ctx;
  const headers = ['id', 'credits', 'price'].map((key) => cat.t(`tables.packs.${key}`));
  const rows = source.pricing.packs.map((pack) => {
    const price = formatPrice(pack.priceCents, source.pricing.currency, locale);
    return `<tr${attrString({
      'data-vfw-pack': pack.id,
      'data-vfw-credits': pack.credits,
      'data-vfw-price-cents': pack.priceCents,
    })}><th scope="row">${e(cat.t(`packs.${pack.id}`))}</th><td>${pack.credits}</td><td>${e(price)}</td></tr>`;
  });
  return `${table(ctx, headers, rows)}<p class="table-note">${e(cat.t('pricing.note', { currency: source.pricing.currency }))}</p>`;
}

function accessibilityTable(ctx: RenderContext): string {
  const { source, cat } = ctx;
  const rows = [
    `<tr><th scope="row">${e(cat.t('tables.accessibility.target'))}</th><td>${e(source.accessibility.target)}</td></tr>`,
    `<tr><th scope="row">${e(cat.t('tables.accessibility.status'))}</th><td>${e(cat.t(`accessibilityStatus.${source.accessibility.status}`))}</td></tr>`,
  ];
  return table(ctx, [cat.t('tables.field'), cat.t('tables.value')], rows, {
    'data-vfw-accessibility-target': source.accessibility.target,
    'data-vfw-accessibility-status': source.accessibility.status,
  });
}

function operatorTable(ctx: RenderContext): string {
  const { source, cat } = ctx;
  const rows = OPERATOR_FIELDS.map((field) => {
    const value = source.operator[field];
    let cell: string;
    if (field === 'website') {
      cell = `<a href="${e(value)}" rel="noopener noreferrer">${e(value)}</a>`;
    } else if (field.endsWith('Email')) {
      cell = `<a href="mailto:${e(value)}">${e(value)}</a>`;
    } else {
      cell = e(value);
    }
    return `<tr><th scope="row">${e(cat.t(`tables.operator.${field}`))}</th><td>${cell}</td></tr>`;
  });
  return table(ctx, [cat.t('tables.field'), cat.t('tables.value')], rows);
}

function odrLink(ctx: RenderContext): string {
  const url = ctx.cat.t('links.odr.url');
  if (!/^https:\/\//.test(url)) return '';
  return `<p><a href="${e(url)}" rel="noopener noreferrer" target="_blank">${e(ctx.cat.t('links.odr.label'))}</a></p>`;
}

function optOutLink(ctx: RenderContext): string {
  return `<p><a href="/opt-out">${e(ctx.cat.t('shell.optOut'))}</a></p>`;
}

function pageSpecs(slug: LegalPageSlug, ctx: RenderContext): SectionSpec[] {
  switch (slug) {
    case 'privacy':
      return [
        { id: 'controller' },
        { id: 'data' },
        { id: 'purposes' },
        { id: 'processors', extras: processorTable(ctx) },
        { id: 'transfers' },
        { id: 'retention', extras: retentionTable(ctx) },
        { id: 'cookies', extras: cookiesTable(ctx) },
        { id: 'rights' },
        { id: 'security' },
        { id: 'changes' },
      ];
    case 'cookies':
      return [
        { id: 'what' },
        { id: 'current', extras: cookiesTable(ctx) },
        { id: 'preference' },
        { id: 'control' },
        { id: 'changes' },
      ];
    case 'imprint':
      return [
        { id: 'provider', extras: operatorTable(ctx) },
        { id: 'contact' },
        { id: 'content' },
        { id: 'dispute', extras: odrLink(ctx) },
        { id: 'liability' },
        { id: 'changes' },
      ];
    case 'terms':
      return [
        { id: 'scope' },
        { id: 'contract' },
        { id: 'prices', extras: packsTable(ctx) },
        { id: 'payment' },
        { id: 'withdrawal' },
        { id: 'use' },
        { id: 'noAdvice' },
        { id: 'availability' },
        { id: 'liability' },
        { id: 'law' },
        { id: 'changes' },
      ];
    case 'accessibility':
      return [
        { id: 'target', extras: accessibilityTable(ctx) },
        { id: 'measures' },
        { id: 'limitations' },
        { id: 'feedback' },
        { id: 'enforcement' },
      ];
    case 'compliance-register':
      return [
        { id: 'security' },
        { id: 'processors', extras: processorTable(ctx) },
        { id: 'retention', extras: retentionTable(ctx) },
        { id: 'cookies', extras: cookiesTable(ctx) },
        { id: 'frameworks' },
        { id: 'changes' },
      ];
    case 'acceptable-use':
      return [
        { id: 'permitted' },
        { id: 'prohibited' },
        { id: 'ownership' },
        { id: 'limits' },
        { id: 'optout', extras: optOutLink(ctx) },
        { id: 'enforcement' },
        { id: 'contact' },
      ];
  }
}

function pageFacts(slug: LegalPageSlug, source: LegalSource): PageFacts {
  const base: PageFacts = { version: source.version, effectiveDate: source.effectiveDate };
  if (slug === 'privacy' || slug === 'compliance-register') {
    base.processors = source.processors.map(({ id, name }) => ({ id, name }));
    base.retention = source.retention.map((entry) => ({ ...entry }));
    base.cookies = source.cookies.map((cookie) => ({ ...cookie }));
  } else if (slug === 'cookies') {
    base.cookies = source.cookies.map((cookie) => ({ ...cookie }));
  } else if (slug === 'terms') {
    base.packs = source.pricing.packs.map((pack) => ({ ...pack }));
    base.currency = source.pricing.currency;
  } else if (slug === 'accessibility') {
    base.accessibility = { ...source.accessibility };
  }
  return base;
}

function renderSections(ctx: RenderContext, slug: LegalPageSlug, specs: SectionSpec[]): string {
  const { cat } = ctx;
  return specs
    .map((spec, index) => {
      const base = `pages.${slug}.sections.${spec.id}`;
      const heading = cat.t(`${base}.heading`);
      const paragraphs = cat.list(`${base}.body`, ctx.params);
      const items = cat.list(`${base}.items`, ctx.params);
      const after = cat.list(`${base}.after`, ctx.params);
      const listHtml = items.length
        ? `<ul class="legal-list">${items.map((item) => `<li>${e(item)}</li>`).join('')}</ul>`
        : '';
      const afterHtml = after.map((paragraph) => `<p>${e(paragraph)}</p>`).join('');
      return `<section id="${spec.id}" class="legal-section">
  <h2><span class="section-num" aria-hidden="true">${String(index + 1).padStart(2, '0')}</span>${e(heading)}</h2>
  ${paragraphs.map((paragraph) => `<p>${e(paragraph)}</p>`).join('\n  ')}
  ${listHtml}
  ${spec.extras ?? ''}
  ${afterHtml}
</section>`;
    })
    .join('\n');
}

function renderToc(ctx: RenderContext, slug: LegalPageSlug, specs: SectionSpec[]): string {
  const links = specs
    .map((spec) => `<li><a href="#${spec.id}">${e(ctx.cat.t(`pages.${slug}.sections.${spec.id}.heading`))}</a></li>`)
    .join('');
  return `<aside class="toc" aria-label="${e(ctx.cat.t('shell.toc'))}"><p class="toc-title">${e(
    ctx.cat.t('shell.toc'),
  )}</p><ol>${links}</ol></aside>`;
}

const LEGAL_CSS = `
:root{color-scheme:light;--ink:#0f172a;--muted:#475569;--line:#e2e8f0;--bg:#f6f7fb;--card:#ffffff;--brand:#4f46e5;--brand-dark:#3730a3;--soft:#eef2ff;--accent:#f59e0b;}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;font-family:"Segoe UI",system-ui,-apple-system,"Helvetica Neue",Arial,sans-serif;color:var(--ink);line-height:1.65;background:radial-gradient(1200px 600px at 85% -10%,#e0e7ff 0%,rgba(238,242,255,0) 60%),radial-gradient(900px 500px at -10% 20%,#fef3c7 0%,rgba(254,243,199,0) 55%),var(--bg);min-height:100vh;}
a{color:var(--brand-dark)}
a:hover{color:var(--brand)}
.skip-link{position:absolute;left:-9999px;top:0;background:var(--ink);color:#fff;padding:.65rem 1rem;z-index:10;border-radius:0 0 .5rem 0}
.skip-link:focus{left:0}
.site-header{display:flex;align-items:center;justify-content:space-between;gap:1rem;flex-wrap:wrap;max-width:1180px;margin:0 auto;padding:1.15rem 1.5rem}
.brand{display:inline-flex;align-items:center;gap:.65rem;text-decoration:none;color:var(--ink);font-weight:800;letter-spacing:-.02em;font-size:1.12rem}
.brand-mark{width:2.1rem;height:2.1rem;border-radius:.7rem;display:inline-flex;align-items:center;justify-content:center;background:linear-gradient(135deg,#4f46e5,#7c3aed);color:#fff;font-weight:900;box-shadow:0 8px 18px -8px rgba(79,70,229,.7)}
.top-nav{display:flex;gap:1.15rem;flex-wrap:wrap;font-size:.93rem;font-weight:600}
.top-nav a{text-decoration:none;color:var(--muted)}
.top-nav a:hover,.top-nav a:focus-visible{color:var(--brand-dark);text-decoration:underline}
.lang-switch{display:inline-flex;align-items:center;gap:.45rem;border:1px solid var(--line);background:var(--card);border-radius:999px;padding:.4rem .85rem;font-size:.88rem;font-weight:600;text-decoration:none;color:var(--ink);box-shadow:0 6px 16px -12px rgba(15,23,42,.35)}
.lang-switch span{color:var(--muted);font-weight:500}
main{max-width:1180px;margin:0 auto;padding:1rem 1.5rem 3.5rem}
.eyebrow{display:inline-flex;align-items:center;gap:.45rem;margin:0 0 .75rem;color:var(--brand-dark);font-weight:700;font-size:.8rem;letter-spacing:.12em;text-transform:uppercase;background:var(--soft);padding:.35rem .75rem;border-radius:999px}
h1{font-size:clamp(2rem,4vw,2.9rem);line-height:1.12;letter-spacing:-.035em;margin:0 0 .85rem}
.lead{font-size:1.06rem;color:var(--muted);max-width:70ch;margin:0 0 1rem}
.meta-chips{display:flex;gap:.5rem;flex-wrap:wrap;margin-top:.35rem}
.meta-chips span{font-size:.82rem;color:var(--muted);background:var(--card);border:1px solid var(--line);border-radius:999px;padding:.28rem .7rem}
.hero{padding:1.5rem 0 1.25rem;max-width:850px}
.card-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:1rem;margin-top:1.25rem}
.card{display:flex;flex-direction:column;gap:.45rem;border:1px solid var(--line);background:var(--card);border-radius:1.1rem;padding:1.25rem;text-decoration:none;color:var(--ink);box-shadow:0 24px 50px -38px rgba(15,23,42,.45);transition:transform .15s ease,box-shadow .15s ease,border-color .15s ease}
.card:hover,.card:focus-visible{transform:translateY(-3px);border-color:#c7d2fe;box-shadow:0 30px 55px -34px rgba(79,70,229,.5)}
.card h2{margin:0;font-size:1.12rem;letter-spacing:-.01em}
.card p{margin:0;color:var(--muted);font-size:.94rem;flex:1}
.card-link{color:var(--brand-dark);font-weight:700;font-size:.9rem}
.legal-layout{display:grid;grid-template-columns:250px minmax(0,1fr);gap:2rem;align-items:start;padding-top:1rem}
.toc{position:sticky;top:1rem;border:1px solid var(--line);background:var(--card);border-radius:1rem;padding:1rem 1.05rem;box-shadow:0 24px 50px -40px rgba(15,23,42,.4)}
.toc-title{margin:0 0 .55rem;font-size:.75rem;text-transform:uppercase;letter-spacing:.12em;color:var(--muted);font-weight:700}
.toc ol{margin:0;padding-left:1.15rem;display:flex;flex-direction:column;gap:.4rem;font-size:.9rem}
.toc a{color:var(--muted);text-decoration:none}
.toc a:hover,.toc a:focus-visible{color:var(--brand-dark);text-decoration:underline}
.legal-article{border:1px solid var(--line);background:var(--card);border-radius:1.25rem;padding:clamp(1.3rem,3vw,2.4rem);box-shadow:0 32px 70px -50px rgba(15,23,42,.5)}
.article-head{border-bottom:1px solid var(--line);padding-bottom:1.25rem;margin-bottom:1.25rem}
.intro{font-size:1.05rem;color:#334155;background:linear-gradient(135deg,#eef2ff,#f8fafc);border:1px solid #e0e7ff;border-radius:.9rem;padding:1rem 1.1rem;margin:0 0 1.5rem}
.legal-section{padding:1.25rem 0;border-bottom:1px solid var(--line)}
.legal-section:last-of-type{border-bottom:0}
.legal-section h2{display:flex;gap:.65rem;align-items:baseline;margin:0 0 .65rem;font-size:1.22rem;letter-spacing:-.015em}
.section-num{font-size:.78rem;font-weight:800;color:var(--brand);background:var(--soft);border-radius:.45rem;padding:.12rem .4rem;letter-spacing:.04em}
.legal-section p{margin:.55rem 0;color:#334155}
.legal-list{margin:.65rem 0;padding-left:1.25rem;color:#334155;display:flex;flex-direction:column;gap:.35rem}
.table-wrap{overflow-x:auto;margin:1rem 0 .5rem;border:1px solid var(--line);border-radius:.9rem}
table{width:100%;border-collapse:collapse;font-size:.9rem;min-width:560px;background:var(--card)}
th,td{text-align:left;vertical-align:top;padding:.7rem .8rem;border-bottom:1px solid var(--line)}
thead th{background:#f8fafc;color:var(--muted);font-size:.75rem;text-transform:uppercase;letter-spacing:.08em}
tbody tr:last-child th,tbody tr:last-child td{border-bottom:0}
tbody th{font-weight:650;color:var(--ink)}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.86em;background:#f1f5f9;border-radius:.35rem;padding:.1rem .35rem}
.table-note{font-size:.86rem;color:var(--muted)}
.back-top{margin-top:1.25rem;font-size:.9rem;font-weight:600}
.site-footer{border-top:1px solid var(--line);background:rgba(255,255,255,.75);margin-top:2rem}
.footer-inner{max-width:1180px;margin:0 auto;padding:1.75rem 1.5rem;display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.4fr);gap:1.5rem;align-items:start}
.footer-inner p{font-size:.85rem;color:var(--muted);margin:.45rem 0 0}
.footer-links{display:flex;flex-wrap:wrap;gap:.55rem .95rem;justify-content:flex-end;font-size:.88rem}
.footer-links a{color:var(--muted);text-decoration:none}
.footer-links a:hover,.footer-links a:focus-visible,.footer-links a[aria-current="page"]{color:var(--brand-dark);text-decoration:underline}
@media (max-width:900px){.legal-layout{grid-template-columns:1fr}.toc{position:static}.footer-inner{grid-template-columns:1fr}.footer-links{justify-content:flex-start}}
@media (max-width:560px){.site-header{padding:1rem}.top-nav{gap:.8rem;font-size:.86rem}main{padding:.75rem 1rem 2.5rem}.legal-article{border-radius:1rem}}
@media (prefers-reduced-motion:reduce){html{scroll-behavior:auto}.card{transition:none}}
@media print{.site-header,.toc,.site-footer,.back-top{display:none}body{background:#fff}.legal-layout{display:block}.legal-article{border:0;box-shadow:none;padding:0}a{color:inherit;text-decoration:none}.table-wrap{overflow:visible}}
`;

function shellHtml(
  ctx: RenderContext,
  options: { slug: LegalDocumentSlug; title: string; description: string; main: string; langPath: string },
): string {
  const { cat, locale, source } = ctx;
  const other: ActiveLocale = locale === 'en' ? 'tr' : 'en';
  const switchHref = `/locale?lang=${other}&next=${encodeURIComponent(options.langPath)}`;
  const footerLinks = LEGAL_PAGE_SLUGS.map(
    (pageSlug) =>
      `<a href="/legal/${pageSlug}?lang=${locale}"${pageSlug === options.slug ? ' aria-current="page"' : ''}>${e(
        cat.t(`pages.${pageSlug}.title`),
      )}</a>`,
  ).join('');
  return `<!doctype html>
<html lang="${locale}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${e(options.title)} · VigilForWhat</title>
<meta name="description" content="${e(options.description)}">
<meta name="vfw-legal-version" content="${e(source.version)}">
<meta name="vfw-page" content="${options.slug}">
<meta name="vfw-locale" content="${locale}">
<link rel="alternate" hreflang="en" href="${e(options.langPath)}?lang=en">
<link rel="alternate" hreflang="tr" href="${e(options.langPath)}?lang=tr">
<style>${LEGAL_CSS}</style>
</head>
<body id="top">
<a class="skip-link" href="#main">${e(cat.t('shell.skipToContent'))}</a>
<header class="site-header">
  <a class="brand" href="/" aria-label="VigilForWhat"><span class="brand-mark" aria-hidden="true">V</span><span>VigilForWhat</span></a>
  <nav class="top-nav" aria-label="${e(cat.t('shell.home'))}">
    <a href="/">${e(cat.t('shell.home'))}</a>
    <a href="/billing">${e(cat.t('shell.billing'))}</a>
    <a href="/opt-out">${e(cat.t('shell.optOut'))}</a>
  </nav>
  <a class="lang-switch" href="${e(switchHref)}" hreflang="${other}" lang="${other}"><span>${e(
    cat.t('shell.switchLabel'),
  )}</span>${e(cat.t('shell.switchTo'))}</a>
</header>
${options.main}
<footer class="site-footer">
  <div class="footer-inner">
    <div>
      <span class="brand"><span class="brand-mark" aria-hidden="true">V</span><span>VigilForWhat</span></span>
      <p>${e(cat.t('shell.footerNote', { version: source.version }))}</p>
      <p>${e(cat.t('shell.effective', { date: source.effectiveDate }))}</p>
    </div>
    <nav class="footer-links" aria-label="${e(cat.t('shell.allPages'))}">${footerLinks}</nav>
  </div>
</footer>
</body>
</html>`;
}

function metaChips(ctx: RenderContext): string {
  const { cat, source } = ctx;
  return `<div class="meta-chips"><span>${e(cat.t('shell.effective', { date: source.effectiveDate }))}</span><span>${e(
    cat.t('shell.version', { version: source.version }),
  )}</span></div>`;
}

export function renderLegalPage(source: LegalSource, slug: LegalPageSlug, localeInput?: string | null): LegalDocument {
  const ctx = createContext(source, localeInput);
  const { cat } = ctx;
  const specs = pageSpecs(slug, ctx);
  const title = cat.t(`pages.${slug}.title`);
  const description = cat.t(`pages.${slug}.summary`);
  const intro = cat.t(`pages.${slug}.intro`, ctx.params);
  const main = `<main id="main" class="wrap">
  <div class="legal-layout">
    ${renderToc(ctx, slug, specs)}
    <article class="legal-article" data-vfw-page="${slug}">
      <header class="article-head">
        <p class="eyebrow">${e(cat.t('shell.eyebrow'))}</p>
        <h1>${e(title)}</h1>
        <p class="lead">${e(description)}</p>
        ${metaChips(ctx)}
      </header>
      <p class="intro">${e(intro)}</p>
      ${renderSections(ctx, slug, specs)}
      <p class="back-top"><a href="#top">${e(cat.t('shell.backToTop'))}</a></p>
    </article>
  </div>
</main>`;
  const html = shellHtml(ctx, { slug, title, description, main, langPath: `/legal/${slug}` });
  return {
    slug,
    locale: ctx.locale,
    title,
    description,
    html,
    facts: pageFacts(slug, source),
  };
}

export function renderLegalIndex(source: LegalSource, localeInput?: string | null): LegalDocument {
  const ctx = createContext(source, localeInput);
  const { cat } = ctx;
  const title = cat.t('index.title');
  const description = cat.t('index.lead');
  const cards = LEGAL_PAGE_SLUGS.map(
    (slug, index) => `<a class="card" href="/legal/${slug}?lang=${ctx.locale}">
  <span class="eyebrow">${String(index + 1).padStart(2, '0')}</span>
  <h2>${e(cat.t(`pages.${slug}.title`))}</h2>
  <p>${e(cat.t(`pages.${slug}.summary`))}</p>
  <span class="card-link">${e(cat.t('index.open'))} →</span>
</a>`,
  ).join('\n');
  const main = `<main id="main" class="wrap">
  <section class="hero">
    <p class="eyebrow">${e(cat.t('shell.eyebrow'))}</p>
    <h1>${e(title)}</h1>
    <p class="lead">${e(description)}</p>
    ${metaChips(ctx)}
  </section>
  <div class="card-grid" data-vfw-index>
${cards}
  </div>
</main>`;
  const html = shellHtml(ctx, { slug: 'index', title, description, main, langPath: '/legal' });
  return {
    slug: 'index',
    locale: ctx.locale,
    title,
    description,
    html,
    facts: { version: source.version, effectiveDate: source.effectiveDate },
  };
}

export function generateLegalDocuments(source: LegalSource, locales: readonly ActiveLocale[] = ACTIVE_LOCALES): LegalDocument[] {
  const documents: LegalDocument[] = [];
  for (const locale of locales) {
    for (const slug of LEGAL_PAGE_SLUGS) documents.push(renderLegalPage(source, slug, locale));
    documents.push(renderLegalIndex(source, locale));
  }
  return documents;
}
