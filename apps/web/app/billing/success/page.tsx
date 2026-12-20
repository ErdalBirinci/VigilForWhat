import type { Metadata } from 'next';
import BillingSuccess from './BillingSuccess';
import { getRequestLocale } from '../../../lib/i18n';

export const metadata: Metadata = {
  title: 'Payment complete',
  description: 'Your credit purchase status and credit token.',
  robots: { index: false, follow: false },
};

export default async function BillingSuccessPage({
  searchParams,
}: {
  searchParams: Promise<{ session_id?: string | string[] }>;
}) {
  const params = await searchParams;
  const raw = params.session_id;
  const sessionId = Array.isArray(raw) ? (raw[0] ?? '') : (raw ?? '');
  const locale = await getRequestLocale();
  return <BillingSuccess sessionId={sessionId} locale={locale} />;
}
