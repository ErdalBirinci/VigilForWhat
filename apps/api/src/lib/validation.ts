import { z } from 'zod';
import { ApiError } from './errors';

export function parseWithSchema<T>(schema: z.ZodType<T>, value: unknown): T {
  const result = schema.safeParse(value);
  if (!result.success) {
    throw new ApiError(
      400,
      'VALIDATION_ERROR',
      'The request body is invalid.',
      result.error.issues.map((issue) => ({ path: issue.path.join('.'), message: issue.message })),
    );
  }
  return result.data;
}

export const createAuditSchema = z
  .object({
    domain: z.string().trim().min(1).max(2048),
    basis: z.enum(['owner', 'authorised', 'third_party_due_diligence']),
    confirmations: z
      .object({
        passiveOnly: z.literal(true),
        noLegalAdvice: z.literal(true),
      })
      .strict(),
    modules: z.array(z.enum(['M1'])).min(1).max(1).optional(),
  })
  .strict();

export const verifyOwnershipSchema = z
  .object({
    method: z.enum(['dns_txt', 'well_known_file']),
  })
  .strict();

export const optOutSchema = z
  .object({
    domain: z.string().trim().min(1).max(2048),
    reason: z.string().trim().max(500).optional(),
  })
  .strict();

export const miniCaptchaSchema = z.discriminatedUnion('provider', [
  z
    .object({
      provider: z.literal('local'),
      challengeId: z.string().min(1).max(600),
      answer: z.string().trim().min(1).max(8),
    })
    .strict(),
  z
    .object({
      provider: z.literal('turnstile'),
      token: z.string().trim().min(1).max(4096),
    })
    .strict(),
]);

export const miniScanSchema = z
  .object({
    domain: z.string().trim().min(1).max(2048),
    basis: z.enum(['owner', 'authorised']),
    confirmations: z
      .object({
        passiveOnly: z.literal(true),
        noLegalAdvice: z.literal(true),
      })
      .strict(),
    email: z.string().trim().email().max(254).optional(),
    locale: z.enum(['en', 'tr']).optional(),
    captcha: miniCaptchaSchema,
  })
  .strict();

export const unlockMiniSchema = z
  .object({
    creditToken: z.string().trim().min(16).max(512),
  })
  .strict();

export const checkoutSchema = z
  .object({
    packId: z.string().trim().min(1).max(64),
    withdrawalAcknowledged: z.literal(true),
    withdrawalVersion: z.string().trim().min(1).max(64).optional(),
    locale: z.enum(['en', 'tr']).optional(),
  })
  .strict();
