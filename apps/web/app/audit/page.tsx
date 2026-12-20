import type { Metadata } from 'next';
import AuditForm from './AuditForm';

export const metadata: Metadata = {
  title: 'Email and domain audit',
  description: 'Order a passive email and domain security audit (module M1) for a domain you own or are authorised to assess.',
};

export default function AuditPage() {
  return <AuditForm />;
}
