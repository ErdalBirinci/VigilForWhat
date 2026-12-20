import { cookies } from 'next/headers';
import { createTranslator, resolveLocale, type ActiveLocale, type Translator } from '@vigil/i18n';

export const LOCALE_COOKIE = 'vfw_lang';

/** Reads the language cookie set by /locale. Unknown or missing values fall back to English. */
export async function getRequestLocale(): Promise<ActiveLocale> {
  const store = await cookies();
  return resolveLocale(store.get(LOCALE_COOKIE)?.value);
}

export async function getTranslator(): Promise<Translator> {
  const locale = await getRequestLocale();
  return createTranslator(locale);
}
