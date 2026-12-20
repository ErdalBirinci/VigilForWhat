import type { Metadata } from 'next';
import MiniScanForm from './MiniScanForm';
import { getRequestLocale } from '../../lib/i18n';

export const metadata: Metadata = {
  title: 'Free mini scan',
  description: 'Run a free passive mini scan for a domain you own or are authorised to assess. Unlock the full report with one credit.',
};

export default async function MiniPage() {
  const locale = await getRequestLocale();
  return <MiniScanForm locale={locale} />;
}
