import en from '../messages/en.json';
import tr from '../messages/tr.json';

export const ACTIVE_LOCALES = ['en', 'tr'] as const;
export type ActiveLocale = (typeof ACTIVE_LOCALES)[number];

/** Architecture is ready for these locales; they fall back to English until their catalog is complete. */
export const PLANNED_LOCALES = ['de', 'fi', 'fr'] as const;
export type PlannedLocale = (typeof PLANNED_LOCALES)[number];
export type Locale = ActiveLocale | PlannedLocale;

export const DEFAULT_LOCALE: ActiveLocale = 'en';

export const LOCALE_LABELS: Record<Locale, string> = {
  en: 'English',
  tr: 'Türkçe',
  de: 'Deutsch',
  fi: 'Suomi',
  fr: 'Français',
};

export const LOCALE_HTML_LANG: Record<Locale, string> = {
  en: 'en',
  tr: 'tr',
  de: 'de',
  fi: 'fi',
  fr: 'fr',
};

type NestedMessages = { [key: string]: string | NestedMessages };

function flatten(input: NestedMessages, prefix = ''): Record<string, string> {
  const result: Record<string, string> = {};
  for (const [key, value] of Object.entries(input)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (typeof value === 'string') result[path] = value;
    else Object.assign(result, flatten(value, path));
  }
  return result;
}

const flatCatalogs: Record<ActiveLocale, Record<string, string>> = {
  en: flatten(en as NestedMessages),
  tr: flatten(tr as NestedMessages),
};

export function isActiveLocale(value: unknown): value is ActiveLocale {
  return typeof value === 'string' && (ACTIVE_LOCALES as readonly string[]).includes(value);
}

export function isLocale(value: unknown): value is Locale {
  return (
    typeof value === 'string' &&
    ((ACTIVE_LOCALES as readonly string[]).includes(value) || (PLANNED_LOCALES as readonly string[]).includes(value))
  );
}

/** Accepts values such as "tr", "tr-TR", "de-AT" and returns a known locale, if any. */
export function normalizeLocale(input: string | null | undefined): Locale | undefined {
  if (!input) return undefined;
  const base = input.trim().toLowerCase().split(/[-_]/)[0];
  return isLocale(base) ? base : undefined;
}

/** Unknown locales and planned locales fall back to English. */
export function resolveLocale(input: string | null | undefined, fallback: ActiveLocale = DEFAULT_LOCALE): ActiveLocale {
  const normalized = normalizeLocale(input);
  return normalized && isActiveLocale(normalized) ? normalized : fallback;
}

/** Resolves the best active locale from a list of Accept-Language style values. */
export function resolveLocaleFromHeader(header: string | null | undefined, fallback: ActiveLocale = DEFAULT_LOCALE): ActiveLocale {
  if (!header) return fallback;
  const candidates = header
    .split(',')
    .map((part) => part.trim().split(';')[0])
    .map((tag) => normalizeLocale(tag))
    .filter((tag): tag is Locale => Boolean(tag));
  for (const candidate of candidates) {
    if (isActiveLocale(candidate)) return candidate;
  }
  return fallback;
}

export function getCatalog(locale: string | null | undefined): Record<string, string> {
  return flatCatalogs[resolveLocale(locale)];
}

export function listMessageKeys(): string[] {
  return Object.keys(flatCatalogs.en).sort();
}

export function hasMessage(locale: string | null | undefined, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(flatCatalogs[resolveLocale(locale)], key);
}

export type MessageParams = Record<string, string | number | null | undefined>;

export type Translator = {
  locale: ActiveLocale;
  t(key: string, params?: MessageParams): string;
};

function interpolate(template: string, params?: MessageParams): string {
  if (!params) return template;
  return template.replace(/\{([a-zA-Z0-9_.-]+)\}/g, (match, name: string) => {
    const value = params[name];
    return value === undefined || value === null ? match : String(value);
  });
}

/** Creates a translator for an active locale. Unknown keys fall back to English, then to the key itself. */
export function createTranslator(localeInput?: string | null): Translator {
  const locale = resolveLocale(localeInput);
  const primary = flatCatalogs[locale];
  const fallback = flatCatalogs.en;
  return {
    locale,
    t(key: string, params?: MessageParams): string {
      const template = primary[key] ?? fallback[key] ?? key;
      return interpolate(template, params);
    },
  };
}

/** Formats a UTC timestamp for display in the selected locale. */
export function formatDateTime(value: string | undefined, localeInput?: string | null): string {
  if (!value) return '';
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return value;
  const locale = resolveLocale(localeInput) === 'tr' ? 'tr-TR' : 'en-GB';
  return `${new Intl.DateTimeFormat(locale, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
    timeZone: 'UTC',
  }).format(date)} UTC`;
}

export { flatCatalogs as catalogs };
