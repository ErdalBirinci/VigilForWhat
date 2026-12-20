import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { extname, join, relative, resolve } from 'node:path';
import { ACTIVE_LOCALES, type ActiveLocale } from '@vigil/i18n';
import { createLegalCatalog, legalArrayCatalogs, legalCatalogs } from './catalog';
import { generateLegalDocuments, type LegalDocument, type LegalDocumentSlug } from './generator';
import { LEGAL_PAGE_SLUGS, formatPrice, retentionAmount, type LegalSource } from './source';

type FactTable = 'processors' | 'retention' | 'cookies' | 'packs' | 'accessibility';

interface ExtractedFacts {
  processors: Array<{ id: string; name: string }>;
  retention: Array<{ id: string; months?: number; years?: number; days?: number }>;
  cookies: Array<{ id: string; months: number; type: string; party: string }>;
  packs: Array<{ id: string; credits: number; priceCents: number }>;
  accessibility: Array<{ target: string; status: string }>;
}

const EXPECTED_TABLES: Record<LegalDocumentSlug, FactTable[]> = {
  index: [],
  privacy: ['processors', 'retention', 'cookies'],
  cookies: ['cookies'],
  imprint: [],
  terms: ['packs'],
  accessibility: ['accessibility'],
  'compliance-register': ['processors', 'retention', 'cookies'],
  'acceptable-use': [],
};

const FACT_TABLES: FactTable[] = ['processors', 'retention', 'cookies', 'packs', 'accessibility'];

const PRICE_PATTERN = /(?:€\s?\d+[.,]\d{2}|\d+[.,]\d{2}\s?€)/g;
const CODE_PRICE_PATTERN = /€\s?\d+[.,]\d{2}/g;
const DURATION_PATTERN: Record<ActiveLocale, RegExp> = {
  en: /\b\d+\s+(?:months?|years?|days?)\b/g,
  tr: /\b\d+\s+(?:ay|yıl|gün)\b/g,
};

export interface LegalCheckOptions {
  rootDir?: string;
  locales?: readonly ActiveLocale[];
}

export interface LegalCheckResult {
  ok: boolean;
  errors: string[];
  documentCount: number;
  documents: LegalDocument[];
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function decodeEntities(value: string): string {
  return value
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, '&');
}

function stripStyles(html: string): string {
  return html.replace(/<style[\s\S]*?<\/style>/gi, ' ').replace(/<script[\s\S]*?<\/script>/gi, ' ');
}

function textOf(html: string): string {
  return decodeEntities(stripStyles(html).replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ')).trim();
}

function parseAttrs(tag: string): Record<string, string> {
  const attrs: Record<string, string> = {};
  const re = /([a-zA-Z0-9_:-]+)\s*=\s*"([^"]*)"/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(tag))) attrs[match[1]] = decodeEntities(match[2]);
  return attrs;
}

function tagsWithAttr(html: string, attr: string): Array<Record<string, string>> {
  const re = new RegExp(`<[a-z][^>]*\\b${attr}="[^"]*"[^>]*>`, 'gi');
  return [...html.matchAll(re)].map((match) => parseAttrs(match[0]));
}

function extractFacts(html: string): ExtractedFacts {
  return {
    processors: tagsWithAttr(html, 'data-vfw-processor').map((attrs) => ({
      id: attrs['data-vfw-processor'],
      name: attrs['data-vfw-processor-name'] ?? '',
    })),
    retention: tagsWithAttr(html, 'data-vfw-retention').map((attrs) => {
      const entry: { id: string; months?: number; years?: number; days?: number } = { id: attrs['data-vfw-retention'] };
      for (const unit of ['months', 'years', 'days'] as const) {
        const raw = attrs[`data-vfw-${unit}`];
        if (raw !== undefined) entry[unit] = Number(raw);
      }
      return entry;
    }),
    cookies: tagsWithAttr(html, 'data-vfw-cookie').map((attrs) => ({
      id: attrs['data-vfw-cookie'],
      months: Number(attrs['data-vfw-cookie-months']),
      type: attrs['data-vfw-cookie-type'] ?? '',
      party: attrs['data-vfw-cookie-party'] ?? '',
    })),
    packs: tagsWithAttr(html, 'data-vfw-pack').map((attrs) => ({
      id: attrs['data-vfw-pack'],
      credits: Number(attrs['data-vfw-credits']),
      priceCents: Number(attrs['data-vfw-price-cents']),
    })),
    accessibility: tagsWithAttr(html, 'data-vfw-accessibility-target').map((attrs) => ({
      target: attrs['data-vfw-accessibility-target'] ?? '',
      status: attrs['data-vfw-accessibility-status'] ?? '',
    })),
  };
}

function canonicalFacts(source: LegalSource): ExtractedFacts {
  return {
    processors: source.processors.map(({ id, name }) => ({ id, name })),
    retention: source.retention.map((entry) => ({ ...entry })),
    cookies: source.cookies.map((cookie) => ({ ...cookie })),
    packs: source.pricing.packs.map((pack) => ({ ...pack })),
    accessibility: [{ ...source.accessibility }],
  };
}

function metaContent(html: string, name: string): string | undefined {
  const re = new RegExp(`<meta[^>]*name="${name}"[^>]*content="([^"]*)"[^>]*>`, 'i');
  return re.exec(html)?.[1];
}

function placeholders(template: string): string[] {
  return [...template.matchAll(/\{([a-zA-Z0-9_.-]+)\}/g)].map((match) => match[1]).sort();
}

function checkCatalogParity(errors: string[]): void {
  for (const locale of ACTIVE_LOCALES) {
    if (Object.keys(legalCatalogs[locale]).length === 0) errors.push(`Catalog ${locale} is empty`);
  }
  const enKeys = Object.keys(legalCatalogs.en).sort();
  const otherKeys = Object.keys(legalCatalogs.tr).sort();
  if (JSON.stringify(enKeys) !== JSON.stringify(otherKeys)) {
    errors.push('Legal catalogs en and tr have different keys');
  }
  for (const key of enKeys) {
    if (!(key in legalCatalogs.tr)) {
      errors.push(`Missing Turkish legal copy for ${key}`);
      continue;
    }
    if (JSON.stringify(placeholders(legalCatalogs.en[key])) !== JSON.stringify(placeholders(legalCatalogs.tr[key]))) {
      errors.push(`Placeholder mismatch between en and tr for ${key}`);
    }
  }
  const enArrayKeys = Object.keys(legalArrayCatalogs.en).sort();
  const trArrayKeys = Object.keys(legalArrayCatalogs.tr).sort();
  if (JSON.stringify(enArrayKeys) !== JSON.stringify(trArrayKeys)) {
    errors.push('Legal list copy en and tr have different keys');
  }
  for (const key of enArrayKeys) {
    const enItems = legalArrayCatalogs.en[key] ?? [];
    const trItems = legalArrayCatalogs.tr[key] ?? [];
    if (enItems.length !== trItems.length) {
      errors.push(`List length mismatch between en and tr for ${key}`);
      continue;
    }
    for (let index = 0; index < enItems.length; index += 1) {
      if (JSON.stringify(placeholders(enItems[index])) !== JSON.stringify(placeholders(trItems[index]))) {
        errors.push(`List placeholder mismatch between en and tr for ${key}[${index}]`);
      }
    }
  }
  const en = createLegalCatalog('en');
  const requiredKeys: string[] = [];
  for (const processor of SAMPLE_PROCESSOR_IDS) {
    for (const field of ['role', 'location', 'safeguard', 'data']) requiredKeys.push(`processors.${processor}.${field}`);
  }
  requiredKeys.push(
    'accessibilityStatus.fully_compliant',
    'accessibilityStatus.partially_compliant',
    'accessibilityStatus.not_compliant',
    'retention.period.months',
    'retention.period.years',
    'retention.period.days',
  );
  for (const key of requiredKeys) {
    if (!en.has(key) || en.t(key) === key) errors.push(`Missing legal copy for required key ${key}`);
  }
}

const SAMPLE_PROCESSOR_IDS = ['stripe', 'resend', 'cloudflare', 'hosting'];

function checkCatalogSourceCoverage(source: LegalSource, errors: string[]): void {
  const cat = createLegalCatalog('en');
  for (const processor of source.processors) {
    for (const field of ['role', 'location', 'safeguard', 'data']) {
      if (!cat.has(`processors.${processor.id}.${field}`)) {
        errors.push(`No legal copy for processor ${processor.id} field ${field}`);
      }
    }
  }
  for (const entry of source.retention) {
    for (const field of ['name', 'basis']) {
      if (!cat.has(`retention.${entry.id}.${field}`)) errors.push(`No legal copy for retention ${entry.id} field ${field}`);
    }
  }
  for (const cookie of source.cookies) {
    if (!cat.has(`cookies.${cookie.id}.purpose`)) errors.push(`No legal copy for cookie ${cookie.id}`);
  }
  for (const pack of source.pricing.packs) {
    if (!cat.has(`packs.${pack.id}`)) errors.push(`No legal copy for pack ${pack.id}`);
  }
  if (!cat.has(`accessibilityStatus.${source.accessibility.status}`)) {
    errors.push(`No legal copy for accessibility status ${source.accessibility.status}`);
  }
}

function checkDocument(doc: LegalDocument, source: LegalSource, canonical: ExtractedFacts, errors: string[]): void {
  const where = `${doc.locale}/${doc.slug}`;
  const html = doc.html;
  const cat = createLegalCatalog(doc.locale);
  const expected = EXPECTED_TABLES[doc.slug];
  const extracted = extractFacts(html);

  if (!new RegExp(`<html[^>]*\\blang="${doc.locale}"`, 'i').test(html)) errors.push(`${where}: html lang does not match locale`);
  if (metaContent(html, 'vfw-page') !== doc.slug) errors.push(`${where}: meta vfw-page does not match slug`);
  if (metaContent(html, 'vfw-legal-version') !== source.version) errors.push(`${where}: meta legal version does not match source`);
  if (metaContent(html, 'vfw-locale') !== doc.locale) errors.push(`${where}: meta locale does not match locale`);
  if (/<script\b/i.test(html)) errors.push(`${where}: legal page must not contain scripts`);
  if (!/<h1[^>]*>/i.test(html)) errors.push(`${where}: legal page has no h1`);
  if (!html.includes(escapeHtml(doc.title))) errors.push(`${where}: title is not rendered`);
  if (!html.includes(escapeHtml(doc.description))) errors.push(`${where}: description is not rendered`);

  const text = textOf(html);
  const leftovers = [...text.matchAll(/\{[a-zA-Z][a-zA-Z0-9_.-]*\}/g)].map((match) => match[0]);
  if (leftovers.length > 0) errors.push(`${where}: unresolved placeholders ${leftovers.join(', ')}`);

  for (const type of FACT_TABLES) {
    if (!expected.includes(type)) {
      if (extracted[type].length > 0) errors.push(`${where}: unexpected ${type} facts on this page`);
      continue;
    }
    if (JSON.stringify(extracted[type]) !== JSON.stringify(canonical[type])) {
      errors.push(`${where}: ${type} facts contradict the legal source`);
    }
    if (type === 'accessibility') {
      if (JSON.stringify(doc.facts.accessibility ?? null) !== JSON.stringify(canonical.accessibility[0] ?? null)) {
        errors.push(`${where}: document facts for ${type} disagree with the legal source`);
      }
    } else if (JSON.stringify(doc.facts[type] ?? []) !== JSON.stringify(canonical[type])) {
      errors.push(`${where}: document facts for ${type} disagree with the legal source`);
    }
  }

  if (expected.includes('processors')) {
    for (const processor of source.processors) {
      if (!text.includes(processor.name)) errors.push(`${where}: processor ${processor.id} (${processor.name}) is not visible`);
      for (const field of ['role', 'location', 'safeguard', 'data']) {
        const copy = cat.t(`processors.${processor.id}.${field}`);
        if (!cat.has(`processors.${processor.id}.${field}`) || copy === `processors.${processor.id}.${field}`) {
          errors.push(`${where}: missing translation processors.${processor.id}.${field}`);
        } else if (!text.includes(copy)) {
          errors.push(`${where}: processor copy ${processor.id}.${field} is not visible`);
        }
      }
    }
  }

  if (expected.includes('retention')) {
    for (const entry of source.retention) {
      const amount = retentionAmount(entry);
      const period = cat.t(`retention.period.${amount.unit}`, { count: amount.count });
      const name = cat.t(`retention.${entry.id}.name`);
      const basis = cat.t(`retention.${entry.id}.basis`);
      if (!text.includes(period)) errors.push(`${where}: retention period ${entry.id} (${period}) is not visible`);
      if (!text.includes(name)) errors.push(`${where}: retention record ${entry.id} is not visible`);
      if (!text.includes(basis)) errors.push(`${where}: retention basis ${entry.id} is not visible`);
    }
  }

  if (expected.includes('cookies')) {
    for (const cookie of source.cookies) {
      const purpose = cat.t(`cookies.${cookie.id}.purpose`);
      const duration = cat.t('retention.period.months', { count: cookie.months });
      if (!text.includes(cookie.id)) errors.push(`${where}: cookie ${cookie.id} is not visible`);
      if (!text.includes(purpose)) errors.push(`${where}: cookie purpose ${cookie.id} is not visible`);
      if (!text.includes(duration)) errors.push(`${where}: cookie duration ${cookie.id} (${duration}) is not visible`);
    }
  }

  const allowedPrices = source.pricing.packs
    .map((pack) => formatPrice(pack.priceCents, source.pricing.currency, doc.locale))
    .filter((value, index, all) => all.indexOf(value) === index);

  if (expected.includes('packs')) {
    for (const pack of source.pricing.packs) {
      const price = formatPrice(pack.priceCents, source.pricing.currency, doc.locale);
      const name = cat.t(`packs.${pack.id}`);
      if (!text.includes(price)) errors.push(`${where}: price for pack ${pack.id} (${price}) is not visible`);
      if (!text.includes(name)) errors.push(`${where}: pack name ${pack.id} is not visible`);
    }
    if (!text.includes(cat.t('pricing.note', { currency: source.pricing.currency }))) {
      errors.push(`${where}: pricing note is not visible`);
    }
  }

  if (expected.includes('accessibility')) {
    const status = cat.t(`accessibilityStatus.${source.accessibility.status}`);
    if (!text.includes(source.accessibility.target)) errors.push(`${where}: accessibility target is not visible`);
    if (!text.includes(status)) errors.push(`${where}: accessibility status is not visible`);
  }

  if (doc.slug === 'imprint') {
    for (const value of Object.values(source.operator)) {
      if (!text.includes(value)) errors.push(`${where}: operator detail missing from imprint: ${value}`);
    }
    if (!text.includes(cat.t('links.odr.label'))) errors.push(`${where}: dispute resolution link is not visible`);
  }

  const pricesFound = text.match(PRICE_PATTERN) ?? [];
  for (const price of pricesFound) {
    if (!allowedPrices.includes(price.trim())) errors.push(`${where}: price ${price} is not in the legal source`);
  }

  const allowedDurations = new Set<string>();
  for (const entry of source.retention) {
    const amount = retentionAmount(entry);
    allowedDurations.add(cat.t(`retention.period.${amount.unit}`, { count: amount.count }));
  }
  for (const cookie of source.cookies) {
    allowedDurations.add(cat.t('retention.period.months', { count: cookie.months }));
  }
  const durationsFound = text.match(DURATION_PATTERN[doc.locale]) ?? [];
  for (const duration of durationsFound) {
    if (!allowedDurations.has(duration)) errors.push(`${where}: duration ${duration} is not in the legal source`);
  }
}

export function validateLegalDocuments(documents: readonly LegalDocument[], source: LegalSource): string[] {
  const errors: string[] = [];
  checkCatalogParity(errors);
  checkCatalogSourceCoverage(source, errors);

  const expectedSlugs: LegalDocumentSlug[] = [...LEGAL_PAGE_SLUGS, 'index'];
  const canonical = canonicalFacts(source);
  const byKey = new Map<string, LegalDocument[]>();
  for (const doc of documents) {
    const key = `${doc.locale}/${doc.slug}`;
    byKey.set(key, [...(byKey.get(key) ?? []), doc]);
  }

  for (const locale of ACTIVE_LOCALES) {
    for (const slug of expectedSlugs) {
      const docs = byKey.get(`${locale}/${slug}`) ?? [];
      if (docs.length === 0) errors.push(`Missing legal document ${locale}/${slug}`);
      if (docs.length > 1) errors.push(`Duplicate legal document ${locale}/${slug}`);
    }
  }
  for (const doc of documents) {
    if (!ACTIVE_LOCALES.includes(doc.locale)) errors.push(`Unsupported legal document locale ${doc.locale}`);
    if (!expectedSlugs.includes(doc.slug)) errors.push(`Unsupported legal document slug ${doc.slug}`);
  }

  const validDocuments = documents.filter((doc) => ACTIVE_LOCALES.includes(doc.locale) && expectedSlugs.includes(doc.slug));
  for (const doc of validDocuments) checkDocument(doc, source, canonical, errors);

  for (const locale of ACTIVE_LOCALES) {
    for (const type of FACT_TABLES) {
      const holders = validDocuments.filter((doc) => doc.locale === locale && EXPECTED_TABLES[doc.slug].includes(type));
      if (holders.length < 2) continue;
      const signatures = holders.map((doc) => JSON.stringify(extractFacts(doc.html)[type]));
      if (new Set(signatures).size > 1) {
        errors.push(
          `Contradiction between ${holders.map((doc) => doc.slug).join(', ')} (${locale}) about ${type}`,
        );
      }
    }
  }

  return [...new Set(errors)];
}

const SKIP_DIRS = new Set(['node_modules', '.next', 'dist', 'coverage', '.git', 'test', 'tests', '__tests__', '.data']);
const CODE_EXTENSIONS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs']);

function listSourceFiles(dir: string): string[] {
  if (!existsSync(dir)) return [];
  const files: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const stats = statSync(full);
    if (stats.isDirectory()) {
      if (!SKIP_DIRS.has(entry)) files.push(...listSourceFiles(full));
    } else if (stats.isFile()) {
      const ext = extname(entry);
      if (!CODE_EXTENSIONS.has(ext)) continue;
      if (/\.(test|spec)\.[cm]?[jt]sx?$/.test(entry)) continue;
      files.push(full);
    }
  }
  return files;
}

function checkCodeForHardcodedValues(source: LegalSource, rootDir: string, errors: string[]): void {
  const roots = [join(rootDir, 'apps', 'web'), join(rootDir, 'apps', 'api', 'src')];
  const cookieIds = new Set(source.cookies.map((cookie) => cookie.id));
  for (const root of roots) {
    for (const file of listSourceFiles(root)) {
      const content = readFileSync(file, 'utf8');
      const rel = relative(rootDir, file).replace(/\\/g, '/');
      const priceLiterals = content.match(CODE_PRICE_PATTERN) ?? [];
      for (const literal of priceLiterals) errors.push(`${rel}: hard-coded price literal ${literal}`);
      if (/\bpriceCents\s*[:=]\s*\d+/.test(content)) errors.push(`${rel}: hard-coded priceCents value`);
      const cookieSetters = /cookies(?:\(\))?\.set\(\s*['"]([a-z0-9_]+)['"]/g;
      let match: RegExpExecArray | null;
      while ((match = cookieSetters.exec(content))) {
        if (!cookieIds.has(match[1])) {
          errors.push(`${rel}: cookie ${match[1]} is set in code but missing from the cookie policy`);
        }
      }
    }
  }
}

export function checkLegalConsistency(source: LegalSource, options: LegalCheckOptions = {}): LegalCheckResult {
  const locales = options.locales ?? ACTIVE_LOCALES;
  const documents = generateLegalDocuments(source, locales);
  const errors = validateLegalDocuments(documents, source);
  if (options.rootDir) {
    checkCatalogParity(errors);
    checkCodeForHardcodedValues(source, resolve(options.rootDir), errors);
  }
  const uniqueErrors = [...new Set(errors)];
  return {
    ok: uniqueErrors.length === 0,
    errors: uniqueErrors,
    documentCount: documents.length,
    documents,
  };
}
