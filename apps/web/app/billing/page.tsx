import type { Metadata } from 'next';
import BillingClient from './BillingClient';
import { getRequestLocale } from '../../lib/i18n';

export const metadata: Metadata = {
  title: 'Credits and pricing',
  description: 'Buy audit credits to unlock the full report for a free mini scan. Payment is handled by Stripe Checkout.',
};

export default async function BillingPage() {
  const locale = await getRequestLocale();
  return <BillingClient locale={locale} />;
}
