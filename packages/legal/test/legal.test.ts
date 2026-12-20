import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { stringify as stringifyYaml } from 'yaml';
import { describe, expect, it } from 'vitest';
import {
  LEGAL_PAGE_SLUGS,
  checkLegalConsistency,
  formatPrice,
  generateLegalDocuments,
  loadLegalSource,
  renderLegalIndex,
  renderLegalPage,
  validateLegalDocuments,
  type LegalDocument,
  type LegalDocumentSlug,
  type LegalSource,
} from '../src/index';

function cloneDocs(docs: readonly LegalDocument[]): LegalDocument[] {
  return structuredClone(docs) as LegalDocument[];
}

function findDoc(docs: readonly LegalDocument[], slug: LegalDocumentSlug, locale: 'en' | 'tr' = 'en'): LegalDocument {
  const doc = docs.find((item) => item.slug === slug && item.locale === locale);
  if (!doc) throw new Error(`Missing document ${locale}/${slug}`);
  return doc;
}

function replaceOrThrow(haystack: string, search: string, replacement: string): string {
  if (!haystack.includes(search)) throw new Error(`Test fixture text not found: ${search}`);
  return haystack.split(search).join(replacement);
}

describe('legal source', () => {
  it('loads the single source and exposes packs, cookies and operator details', () => {
    const source = loadLegalSource({});
    expect(source.schemaVersion).toBe(1);
    expect(source.pricing.currency).toBe('EUR');
    expect(source.pricing.packs.map((pack) => [pack.credits, pack.priceCents])).toEqual([
      [1, 2999],
      [5, 12999],
      [10, 22999],
    ]);
    expect(source.cookies.map((cookie) => cookie.id)).toContain('vfw_lang');
    expect(source.processors.map((processor) => processor.id)).toEqual(expect.arrayContaining(['stripe', 'resend', 'hosting']));
    expect(source.operator.name).toContain('pending');
  });

  it('applies operator environment overrides and rejects invalid values', () => {
    const source = loadLegalSource({
      LEGAL_OPERATOR_NAME: 'Example Audit GmbH',
      LEGAL_OPERATOR_ADDRESS: 'Example Street 1, Berlin',
      LEGAL_OPERATOR_EMAIL: 'legal@example.test',
    });
    expect(source.operator.name).toBe('Example Audit GmbH');
    expect(source.operator.address).toBe('Example Street 1, Berlin');
    expect(source.operator.email).toBe('legal@example.test');
    expect(() => loadLegalSource({ LEGAL_OPERATOR_EMAIL: 'not-an-email' })).toThrow();
  });

  it('rejects a source with incomplete credit packs', () => {
    const source = loadLegalSource({});
    const broken = structuredClone(source) as LegalSource;
    broken.pricing.packs = broken.pricing.packs.slice(0, 2);
    expect(() => loadLegalSource({}, stringifyYaml(broken))).toThrow(/Credit packs must cover/);
  });

  it('formats prices for each locale from integer cents', () => {
    expect(formatPrice(2999, 'EUR', 'en')).toContain('29.99');
    expect(formatPrice(2999, 'EUR', 'tr')).toContain('29,99');
    expect(formatPrice(12999, 'EUR', 'en')).toBe(formatPrice(12999, 'EUR', 'en'));
  });
});

describe('legal page generation', () => {
  const source = loadLegalSource({});

  it('renders every legal page and index in English and Turkish from the source', () => {
    const docs = generateLegalDocuments(source);
    expect(docs).toHaveLength((LEGAL_PAGE_SLUGS.length + 1) * 2);
    for (const doc of docs) {
      expect(doc.html).toContain('<!doctype html>');
      expect(doc.html).toContain(`<html lang="${doc.locale}">`);
      expect(doc.html).not.toContain('<script');
      expect(doc.html).toContain(`<meta name="vfw-page" content="${doc.slug}">`);
      expect(doc.html).toContain(`content="${source.version}"`);
    }

    const enPrivacy = renderLegalPage(source, 'privacy', 'en');
    expect(enPrivacy.html).toContain('Privacy notice');
    expect(enPrivacy.html).toContain('Stripe Payments Europe, Ltd.');
    expect(enPrivacy.html).toContain('24 months');
    expect(enPrivacy.html).toContain('data-vfw-retention="billing_records" data-vfw-years="10"');
    expect(enPrivacy.html).toContain(source.operator.privacyEmail);

    const trPrivacy = renderLegalPage(source, 'privacy', 'tr-TR');
    expect(trPrivacy.locale).toBe('tr');
    expect(trPrivacy.html).toContain('Gizlilik bildirimi');
    expect(trPrivacy.html).toContain('24 ay');
    expect(trPrivacy.html).toContain('Stripe Payments Europe, Ltd.');

    const enTerms = renderLegalPage(source, 'terms', 'en');
    const trTerms = renderLegalPage(source, 'terms', 'tr');
    expect(enTerms.html).toContain('Single credit');
    expect(enTerms.html).toContain(formatPrice(2999, 'EUR', 'en'));
    expect(enTerms.html).toContain('data-vfw-pack="pack10" data-vfw-credits="10" data-vfw-price-cents="22999"');
    expect(trTerms.html).toContain('Tek kredi');
    expect(trTerms.html).toContain(formatPrice(2999, 'EUR', 'tr'));
    expect(trTerms.html).toContain('data-vfw-pack="pack5" data-vfw-credits="5" data-vfw-price-cents="12999"');

    const trCookies = renderLegalPage(source, 'cookies', 'tr');
    expect(trCookies.html).toContain('vfw_lang');
    expect(trCookies.html).toContain('data-vfw-cookie="vfw_lang" data-vfw-cookie-months="12"');
    expect(trCookies.html).toContain('12 ay');

    const index = renderLegalIndex(source, 'en');
    for (const slug of LEGAL_PAGE_SLUGS) expect(index.html).toContain(`/legal/${slug}?lang=en`);
    expect(index.html).toContain('Compliance register');
    expect(index.html).toContain('Acceptable use policy');
  });

  it('falls back to English for planned or unknown locales', () => {
    const page = renderLegalPage(source, 'imprint', 'de-DE');
    expect(page.locale).toBe('en');
    expect(page.html).toContain('>Imprint<');
  });
});

describe('legal consistency check', () => {
  const source = loadLegalSource({});

  it('passes on generated documents and has no contradictions', () => {
    const result = checkLegalConsistency(source);
    expect(result.errors).toEqual([]);
    expect(result.ok).toBe(true);
    expect(result.documentCount).toBe((LEGAL_PAGE_SLUGS.length + 1) * 2);
  });

  it('detects a changed price on the terms page', () => {
    const docs = cloneDocs(generateLegalDocuments(source));
    const terms = findDoc(docs, 'terms', 'en');
    terms.html = replaceOrThrow(terms.html, 'data-vfw-price-cents="2999"', 'data-vfw-price-cents="3999"');
    terms.html = replaceOrThrow(terms.html, formatPrice(2999, 'EUR', 'en'), formatPrice(3999, 'EUR', 'en'));
    const errors = validateLegalDocuments(docs, source);
    expect(errors.some((error) => error.includes('packs facts contradict the legal source'))).toBe(true);
    expect(errors.some((error) => error.includes('is not in the legal source'))).toBe(true);
  });

  it('detects a changed retention period on one page and cross-page contradictions', () => {
    const docs = cloneDocs(generateLegalDocuments(source));
    const privacy = findDoc(docs, 'privacy', 'en');
    privacy.html = replaceOrThrow(privacy.html, 'data-vfw-months="24"', 'data-vfw-months="36"');
    privacy.html = replaceOrThrow(privacy.html, '24 months', '36 months');
    const errors = validateLegalDocuments(docs, source);
    expect(errors.some((error) => error.includes('retention facts contradict the legal source'))).toBe(true);
    expect(errors.some((error) => error.includes('duration 36 months is not in the legal source'))).toBe(true);
    expect(errors.some((error) => error.includes('Contradiction between privacy, compliance-register (en) about retention'))).toBe(
      true,
    );
  });

  it('detects contradictory cookie durations between pages', () => {
    const docs = cloneDocs(generateLegalDocuments(source));
    const cookies = findDoc(docs, 'cookies', 'en');
    cookies.html = replaceOrThrow(cookies.html, 'data-vfw-cookie-months="12"', 'data-vfw-cookie-months="6"');
    cookies.html = replaceOrThrow(cookies.html, '12 months', '6 months');
    const errors = validateLegalDocuments(docs, source);
    expect(errors.some((error) => error.includes('cookies facts contradict the legal source'))).toBe(true);
    expect(
      errors.some((error) => error.includes('Contradiction between privacy, cookies, compliance-register (en) about cookies')),
    ).toBe(true);
  });

  it('detects a mislabelled processor and a missing processor row', () => {
    const docs = cloneDocs(generateLegalDocuments(source));
    const register = findDoc(docs, 'compliance-register', 'en');
    register.html = replaceOrThrow(
      register.html,
      'data-vfw-processor-name="Stripe Payments Europe, Ltd."',
      'data-vfw-processor-name="Stripe Fake Ltd."',
    );
    register.html = replaceOrThrow(register.html, '<th scope="row">Stripe Payments Europe, Ltd.</th>', '<th scope="row">Stripe Fake Ltd.</th>');
    let errors = validateLegalDocuments(docs, source);
    expect(errors.some((error) => error.includes('processors facts contradict the legal source'))).toBe(true);
    expect(errors.some((error) => error.includes('Contradiction between privacy, compliance-register (en) about processors'))).toBe(
      true,
    );

    const docsMissing = cloneDocs(generateLegalDocuments(source));
    const privacy = findDoc(docsMissing, 'privacy', 'en');
    privacy.html = replaceOrThrow(privacy.html, 'data-vfw-processor="resend"', 'data-vfw-processor-removed="resend"');
    errors = validateLegalDocuments(docsMissing, source);
    expect(errors.some((error) => error.includes('processors facts contradict the legal source'))).toBe(true);
  });

  it('detects unresolved placeholders and missing guard language', () => {
    const docs = cloneDocs(generateLegalDocuments(source));
    const imprint = findDoc(docs, 'imprint', 'tr');
    imprint.html = replaceOrThrow(imprint.html, '</article>', '<p>{operatorName} {privacyEmail}</p></article>');
    const errors = validateLegalDocuments(docs, source);
    expect(errors.some((error) => error.includes('tr/imprint: unresolved placeholders'))).toBe(true);
  });

  it('fails when app code hard-codes prices or sets an undocumented cookie', () => {
    const root = mkdtempSync(join(tmpdir(), 'vigil-legal-'));
    try {
      mkdirSync(join(root, 'apps', 'web', 'app'), { recursive: true });
      mkdirSync(join(root, 'apps', 'api', 'src'), { recursive: true });
      writeFileSync(
        join(root, 'apps', 'web', 'app', 'billing-page.ts'),
        "export const price = '€29.99';\nexport function setLang(jar) { jar.cookies.set('tracking_id', 'x'); }\n",
      );
      writeFileSync(join(root, 'apps', 'api', 'src', 'billing.ts'), 'export const pack = { priceCents: 2999 };\n');
      writeFileSync(join(root, 'apps', 'api', 'src', 'billing.test.ts'), "export const price = '€99.99';\n");
      writeFileSync(join(root, 'apps', 'web', 'app', 'locale-ok.ts'), "jar.cookies.set('vfw_lang', 'tr');\n");
      const result = checkLegalConsistency(source, { rootDir: root });
      expect(result.ok).toBe(false);
      expect(result.errors.some((error) => error.includes('apps/web/app/billing-page.ts: hard-coded price literal'))).toBe(true);
      expect(result.errors.some((error) => error.includes('hard-coded priceCents value'))).toBe(true);
      expect(result.errors.some((error) => error.includes('cookie tracking_id is set in code'))).toBe(true);
      expect(result.errors.some((error) => error.includes('billing.test.ts'))).toBe(false);
      expect(result.errors.some((error) => error.includes('vfw_lang'))).toBe(false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
