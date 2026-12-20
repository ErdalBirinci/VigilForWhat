import { describe, expect, it } from 'vitest';
import {
  ACTIVE_LOCALES,
  PLANNED_LOCALES,
  catalogs,
  createTranslator,
  formatDateTime,
  listMessageKeys,
  resolveLocale,
  resolveLocaleFromHeader,
} from '../src/index';

function placeholders(template: string): string[] {
  return [...template.matchAll(/\{([a-zA-Z0-9_.-]+)\}/g)].map((match) => match[1]).sort();
}

describe('i18n catalogs', () => {
  it('keeps English and Turkish catalogs in sync on keys and placeholders', () => {
    const keys = listMessageKeys();
    expect(keys.length).toBeGreaterThan(50);
    for (const locale of ACTIVE_LOCALES) {
      expect(Object.keys(catalogs[locale]).sort()).toEqual(keys);
    }
    for (const key of keys) {
      expect(placeholders(catalogs.tr[key] ?? ''), `placeholders for ${key}`).toEqual(placeholders(catalogs.en[key] ?? ''));
      expect((catalogs.tr[key] ?? '').trim().length, `Turkish translation for ${key}`).toBeGreaterThan(0);
    }
  });

  it('translates and interpolates messages', () => {
    const tr = createTranslator('tr-TR');
    expect(tr.locale).toBe('tr');
    expect(tr.t('report.grade', { grade: 'A' })).toBe('Not A');
    expect(tr.t('mini.step2Heading', { domain: 'example.com' })).toContain('example.com');
    expect(createTranslator('en').t('report.grade', { grade: 'F' })).toBe('Grade F');
    expect(tr.t('missing.key')).toBe('missing.key');
  });

  it('falls back to English for planned and unknown locales', () => {
    for (const locale of PLANNED_LOCALES) {
      expect(resolveLocale(locale)).toBe('en');
      expect(createTranslator(locale).t('report.findings')).toBe('Findings');
    }
    expect(resolveLocale('xx-YY')).toBe('en');
    expect(resolveLocaleFromHeader('de-DE,de;q=0.9,tr;q=0.5')).toBe('tr');
    expect(resolveLocaleFromHeader('tr-TR,tr;q=0.9,en;q=0.8')).toBe('tr');
    expect(resolveLocaleFromHeader('fr-FR,fr;q=0.9')).toBe('en');
  });

  it('formats UTC timestamps for the selected locale', () => {
    expect(formatDateTime('2026-12-20T10:00:00.000Z', 'en')).toContain('UTC');
    expect(formatDateTime('2026-12-20T10:00:00.000Z', 'tr')).toContain('UTC');
    expect(formatDateTime(undefined, 'en')).toBe('');
  });
});
