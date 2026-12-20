import { createHash, createHmac } from 'node:crypto';
import { timingSafeCompare } from '../lib/security';

export const CREDIT_TOKEN_PREFIX = 'vfwc_';
export const CAPTCHA_CHALLENGE_PREFIX = 'vfwcap_';

export function deriveKey(secret: string, purpose: string): Buffer {
  return createHmac('sha256', secret).update(purpose).digest();
}

export function hmacBase64Url(key: Buffer, data: string): string {
  return createHmac('sha256', key).update(data).digest('base64url');
}

export function creditTokenKey(secret: string): Buffer {
  return deriveKey(secret, 'credit-token-v1');
}

export function captchaKey(secret: string): Buffer {
  return deriveKey(secret, 'captcha-challenge-v1');
}

export function sha256Hex(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}

const ACCOUNT_ID_PATTERN = /^[A-Za-z0-9_-]{4,128}$/;

/** Signed capability token: anyone holding it can spend the account credits. It encodes only the account id. */
export function createCreditToken(accountId: string, secret: string): string {
  const payload = Buffer.from(accountId, 'utf8').toString('base64url');
  const unsigned = `${CREDIT_TOKEN_PREFIX}${payload}`;
  return `${unsigned}.${hmacBase64Url(creditTokenKey(secret), unsigned)}`;
}

export function parseCreditToken(tokenInput: string, secret: string): { accountId: string } | null {
  if (typeof tokenInput !== 'string') return null;
  const token = tokenInput.trim();
  if (token.length < 16 || token.length > 512 || !token.startsWith(CREDIT_TOKEN_PREFIX)) return null;
  const separator = token.lastIndexOf('.');
  if (separator <= CREDIT_TOKEN_PREFIX.length) return null;
  const unsigned = token.slice(0, separator);
  const signature = token.slice(separator + 1);
  if (!/^[A-Za-z0-9_-]{20,100}$/.test(signature)) return null;
  const expected = hmacBase64Url(creditTokenKey(secret), unsigned);
  if (!timingSafeCompare(signature, expected)) return null;
  try {
    const accountId = Buffer.from(unsigned.slice(CREDIT_TOKEN_PREFIX.length), 'base64url').toString('utf8');
    return ACCOUNT_ID_PATTERN.test(accountId) ? { accountId } : null;
  } catch {
    return null;
  }
}

export function hashCreditToken(token: string): string {
  return sha256Hex(token.trim());
}
