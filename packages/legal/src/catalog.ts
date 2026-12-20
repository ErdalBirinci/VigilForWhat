import { resolveLocale, type ActiveLocale } from '@vigil/i18n';
import en from '../messages/en.json';
import tr from '../messages/tr.json';

type CatalogNode = string | string[] | { [key: string]: CatalogNode };

const catalogs: Record<ActiveLocale, CatalogNode> = {
  en: en as CatalogNode,
  tr: tr as CatalogNode,
};

export function flattenCatalog(tree: CatalogNode, prefix = '', result: Record<string, string> = {}): Record<string, string> {
  for (const [key, value] of Object.entries(tree)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (typeof value === 'string') result[path] = value;
    else if (Array.isArray(value)) result[path] = value.join('\n');
    else flattenCatalog(value, path, result);
  }
  return result;
}

export function flattenCatalogArrays(tree: CatalogNode, prefix = '', result: Record<string, string[]> = {}): Record<string, string[]> {
  for (const [key, value] of Object.entries(tree)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (Array.isArray(value)) result[path] = value;
    else if (typeof value === 'object') flattenCatalogArrays(value, path, result);
  }
  return result;
}

export const legalCatalogs: Record<ActiveLocale, Record<string, string>> = {
  en: flattenCatalog(catalogs.en),
  tr: flattenCatalog(catalogs.tr),
};

export const legalArrayCatalogs: Record<ActiveLocale, Record<string, string[]>> = {
  en: flattenCatalogArrays(catalogs.en),
  tr: flattenCatalogArrays(catalogs.tr),
};
const arrayCatalogs = legalArrayCatalogs;

export type LegalCatalog = {
  locale: ActiveLocale;
  t(key: string, params?: Record<string, string | number | undefined>): string;
  list(key: string, params?: Record<string, string | number | undefined>): string[];
  has(key: string): boolean;
  hasList(key: string): boolean;
};

function interpolate(template: string, params?: Record<string, string | number | undefined>): string {
  if (!params) return template;
  return template.replace(/\{([a-zA-Z0-9_.-]+)\}/g, (match, name: string) => {
    const value = params[name];
    return value === undefined ? match : String(value);
  });
}

export function createLegalCatalog(localeInput?: string | null): LegalCatalog {
  const locale = resolveLocale(localeInput);
  const primary = legalCatalogs[locale];
  const fallback = legalCatalogs.en;
  const primaryArrays = arrayCatalogs[locale];
  const fallbackArrays = arrayCatalogs.en;
  return {
    locale,
    has(key: string): boolean {
      return primary[key] !== undefined || fallback[key] !== undefined;
    },
    hasList(key: string): boolean {
      return primaryArrays[key] !== undefined || fallbackArrays[key] !== undefined;
    },
    t(key: string, params?: Record<string, string | number | undefined>): string {
      return interpolate(primary[key] ?? fallback[key] ?? key, params);
    },
    list(key: string, params?: Record<string, string | number | undefined>): string[] {
      return (primaryArrays[key] ?? fallbackArrays[key] ?? []).map((item) => interpolate(item, params));
    },
  };
}
