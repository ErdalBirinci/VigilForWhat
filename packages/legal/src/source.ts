import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';

export const LEGAL_SOURCE_PATH = fileURLToPath(new URL('../data/source.yaml', import.meta.url));

const uniqueIds = <T extends { id: string }>(items: T[]) => new Set(items.map((item) => item.id)).size === items.length;

const operatorSchema = z
  .object({
    name: z.string().trim().min(1),
    legalForm: z.string().trim().min(1),
    address: z.string().trim().min(1),
    email: z.string().trim().email(),
    privacyEmail: z.string().trim().email(),
    securityEmail: z.string().trim().email(),
    abuseEmail: z.string().trim().email(),
    representative: z.string().trim().min(1),
    jurisdiction: z.string().trim().min(1),
    website: z.string().trim().url(),
  })
  .strict();

const processorSchema = z.object({ id: z.string().regex(/^[a-z0-9-]+$/), name: z.string().trim().min(1) }).strict();

const retentionSchema = z
  .object({
    id: z.string().regex(/^[a-z0-9_]+$/),
    months: z.number().int().min(1).max(1200).optional(),
    years: z.number().int().min(1).max(100).optional(),
    days: z.number().int().min(1).max(3650).optional(),
  })
  .strict()
  .refine((item) => [item.months, item.years, item.days].filter((value) => value !== undefined).length === 1, {
    message: 'A retention entry must set exactly one of months, years or days',
  });

const cookieSchema = z
  .object({
    id: z.string().regex(/^[a-z0-9_]+$/),
    months: z.number().int().min(1).max(120),
    type: z.enum(['strictly_necessary', 'analytics', 'marketing']),
    party: z.enum(['first_party', 'third_party']),
  })
  .strict();

const packSchema = z
  .object({
    id: z.string().regex(/^[a-z0-9-]+$/),
    credits: z.number().int().min(1).max(100),
    priceCents: z.number().int().min(1).max(1_000_000),
  })
  .strict();

const pricingSchema = z
  .object({
    currency: z.literal('EUR'),
    withdrawalVersion: z.string().trim().min(1),
    packs: z.array(packSchema).min(1),
  })
  .strict();

const accessibilitySchema = z
  .object({
    target: z.literal('WCAG 2.2 AA'),
    status: z.enum(['fully_compliant', 'partially_compliant', 'not_compliant']),
  })
  .strict();

export const legalSourceSchema = z
  .object({
    schemaVersion: z.literal(1),
    version: z.string().trim().min(1),
    effectiveDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
    operator: operatorSchema,
    processors: z.array(processorSchema).min(1),
    retention: z.array(retentionSchema).min(1),
    cookies: z.array(cookieSchema),
    pricing: pricingSchema,
    accessibility: accessibilitySchema,
  })
  .strict()
  .superRefine((source, ctx) => {
    const groups: Array<[string, Array<{ id: string }>]> = [
      ['processors', source.processors],
      ['retention', source.retention],
      ['cookies', source.cookies],
      ['packs', source.pricing.packs],
    ];
    for (const [name, items] of groups) {
      if (!uniqueIds(items)) ctx.addIssue({ code: 'custom', path: [name], message: `Duplicate id in ${name}` });
    }
    const credits = source.pricing.packs.map((pack) => pack.credits).sort((a, b) => a - b);
    if (credits.join(',') !== '1,5,10') {
      ctx.addIssue({ code: 'custom', path: ['pricing', 'packs'], message: 'Credit packs must cover 1, 5 and 10 credits' });
    }
    for (const cookie of source.cookies) {
      if (!/^[a-z0-9_]+$/.test(cookie.id)) {
        ctx.addIssue({ code: 'custom', path: ['cookies'], message: `Invalid cookie id ${cookie.id}` });
      }
    }
  });

export type LegalSource = z.infer<typeof legalSourceSchema>;
export type LegalProcessor = LegalSource['processors'][number];
export type LegalRetention = LegalSource['retention'][number];
export type LegalCookie = LegalSource['cookies'][number];
export type LegalPack = LegalSource['pricing']['packs'][number];

export type LegalPageSlug =
  | 'privacy'
  | 'cookies'
  | 'imprint'
  | 'terms'
  | 'accessibility'
  | 'compliance-register'
  | 'acceptable-use';

export const LEGAL_PAGE_SLUGS: LegalPageSlug[] = [
  'privacy',
  'cookies',
  'imprint',
  'terms',
  'accessibility',
  'compliance-register',
  'acceptable-use',
];

const OPERATOR_ENV_MAP: Record<keyof LegalSource['operator'], string> = {
  name: 'LEGAL_OPERATOR_NAME',
  legalForm: 'LEGAL_OPERATOR_LEGAL_FORM',
  address: 'LEGAL_OPERATOR_ADDRESS',
  email: 'LEGAL_OPERATOR_EMAIL',
  privacyEmail: 'LEGAL_OPERATOR_PRIVACY_EMAIL',
  securityEmail: 'LEGAL_OPERATOR_SECURITY_EMAIL',
  abuseEmail: 'LEGAL_OPERATOR_ABUSE_EMAIL',
  representative: 'LEGAL_OPERATOR_REPRESENTATIVE',
  jurisdiction: 'LEGAL_OPERATOR_JURISDICTION',
  website: 'LEGAL_OPERATOR_WEBSITE',
};

/** Loads legal source from YAML and applies optional operator overrides from the environment. */
export function loadLegalSource(env: NodeJS.ProcessEnv = process.env, yamlText?: string): LegalSource {
  const raw: unknown = parseYaml(yamlText ?? readFileSync(LEGAL_SOURCE_PATH, 'utf8'));
  const parsed = legalSourceSchema.parse(raw);
  const operator = { ...parsed.operator };
  for (const [field, envName] of Object.entries(OPERATOR_ENV_MAP) as Array<[keyof LegalSource['operator'], string]>) {
    const override = env[envName]?.trim();
    if (override) operator[field] = override;
  }
  return legalSourceSchema.parse({ ...parsed, operator });
}

export function retentionAmount(entry: LegalRetention): { unit: 'months' | 'years' | 'days'; count: number } {
  if (entry.months !== undefined) return { unit: 'months', count: entry.months };
  if (entry.years !== undefined) return { unit: 'years', count: entry.years };
  return { unit: 'days', count: entry.days ?? 0 };
}

export function formatPrice(cents: number, currency: string, localeInput?: string | null): string {
  const locale = localeInput?.toLowerCase().startsWith('tr') ? 'tr-TR' : 'en-IE';
  return new Intl.NumberFormat(locale, { style: 'currency', currency, minimumFractionDigits: 2, maximumFractionDigits: 2 })
    .format(cents / 100)
    .replace(/[\u00a0\u202f]/g, ' ');
}
