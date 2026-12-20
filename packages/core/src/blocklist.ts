import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { domainToASCII } from 'node:url';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';

export const BLOCKLIST_CATEGORIES = ['government', 'military', 'critical_infrastructure', 'healthcare'] as const;
export type BlocklistCategory = (typeof BLOCKLIST_CATEGORIES)[number];

const suffixSchema = z
  .object({
    suffix: z.string().trim().min(1).toLowerCase(),
    category: z.enum(BLOCKLIST_CATEGORIES),
    reason: z.string().trim().min(1),
  })
  .strict();

const exactSchema = z
  .object({
    domain: z.string().trim().min(1).toLowerCase(),
    category: z.enum(BLOCKLIST_CATEGORIES),
    reason: z.string().trim().min(1),
  })
  .strict();

const patternSchema = z
  .object({
    pattern: z.string().min(1),
    category: z.enum(BLOCKLIST_CATEGORIES),
    reason: z.string().trim().min(1),
  })
  .strict();

const blocklistSchema = z
  .object({
    version: z.string().trim().min(1),
    updatedAt: z.string().trim().min(1),
    description: z.string().trim().min(1),
    blockedSuffixes: z.array(suffixSchema).min(1),
    blockedExact: z.array(exactSchema),
    blockedLabelPatterns: z.array(patternSchema),
  })
  .strict();

export interface BlocklistConfig {
  version: string;
  updatedAt: string;
  description: string;
  blockedSuffixes: Array<{ suffix: string; category: BlocklistCategory; reason: string }>;
  blockedExact: Array<{ domain: string; category: BlocklistCategory; reason: string }>;
  blockedLabelPatterns: Array<{ pattern: string; category: BlocklistCategory; reason: string }>;
}

export interface BlocklistDecision {
  blocked: boolean;
  category?: BlocklistCategory;
  matched?: string;
  reason?: string;
  policyVersion: string;
}

export function parseBlocklist(yamlText: string): BlocklistConfig {
  const parsed = blocklistSchema.parse(parseYaml(yamlText) as unknown);
  for (const entry of parsed.blockedLabelPatterns) {
    try {
      new RegExp(entry.pattern, 'i');
    } catch {
      throw new Error(`Invalid blocklist pattern: ${entry.pattern}`);
    }
  }
  return parsed;
}

let defaultBlocklist: BlocklistConfig | undefined;

export function getDefaultBlocklist(): BlocklistConfig {
  if (!defaultBlocklist) {
    defaultBlocklist = parseBlocklist(readFileSync(new URL('../data/sensitive-targets.yaml', import.meta.url), 'utf8'));
  }
  return defaultBlocklist;
}

const RESERVED_SUFFIXES = [
  'localhost',
  'local',
  'internal',
  'home.arpa',
  'invalid',
  'test',
  'example',
  'onion',
  'arpa',
];

const LABEL_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD_PATTERN = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/;

export type DomainNormalization =
  | { ok: true; domain: string }
  | { ok: false; code: 'INVALID_DOMAIN' | 'RESERVED_DOMAIN' | 'IP_NOT_ALLOWED'; message: string };

/** Accepts a bare hostname or an origin URL. Rejects paths, ports, credentials, IP literals and reserved names. */
export function normalizeDomain(input: string): DomainNormalization {
  if (typeof input !== 'string') return { ok: false, code: 'INVALID_DOMAIN', message: 'Domain must be a string.' };
  const raw = input.trim();
  if (!raw || raw.length > 2048) return { ok: false, code: 'INVALID_DOMAIN', message: 'Enter a valid public domain name.' };

  let candidate = raw;
  if (raw.includes('://')) {
    let parsed: URL;
    try {
      parsed = new URL(raw);
    } catch {
      return { ok: false, code: 'INVALID_DOMAIN', message: 'Enter a valid public domain name.' };
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { ok: false, code: 'INVALID_DOMAIN', message: 'Only domain names are accepted, not other URL schemes.' };
    }
    if (parsed.username || parsed.password || parsed.port || (parsed.pathname !== '/' && parsed.pathname !== '') || parsed.search || parsed.hash) {
      return {
        ok: false,
        code: 'INVALID_DOMAIN',
        message: 'Enter only a domain name, without a port, path, query or credentials.',
      };
    }
    candidate = parsed.hostname;
  } else if (/[/\\?#@\s]/.test(raw)) {
    return { ok: false, code: 'INVALID_DOMAIN', message: 'Enter only a domain name, for example example.com.' };
  }

  candidate = candidate.replace(/\.$/, '').toLowerCase();
  const bracketed = candidate.startsWith('[') && candidate.endsWith(']');
  if (isIP(bracketed ? candidate.slice(1, -1) : candidate)) {
    return { ok: false, code: 'IP_NOT_ALLOWED', message: 'IP addresses are not accepted. Enter a public domain name.' };
  }

  const ascii = domainToASCII(candidate);
  if (!ascii) return { ok: false, code: 'INVALID_DOMAIN', message: 'Enter a valid public domain name.' };
  if (ascii.length > 253) return { ok: false, code: 'INVALID_DOMAIN', message: 'The domain name is too long.' };
  const labels = ascii.split('.');
  if (labels.length < 2) return { ok: false, code: 'INVALID_DOMAIN', message: 'Enter a full domain name, for example example.com.' };
  if (!labels.every((label) => LABEL_PATTERN.test(label))) {
    return { ok: false, code: 'INVALID_DOMAIN', message: 'The domain name contains invalid characters.' };
  }
  const tld = labels[labels.length - 1]!;
  if (!TLD_PATTERN.test(tld)) return { ok: false, code: 'INVALID_DOMAIN', message: 'The domain name has an invalid top-level domain.' };
  if (RESERVED_SUFFIXES.some((suffix) => ascii === suffix || ascii.endsWith(`.${suffix}`))) {
    return {
      ok: false,
      code: 'RESERVED_DOMAIN',
      message: 'This domain uses a reserved or non-public suffix and cannot be audited.',
    };
  }
  return { ok: true, domain: ascii };
}

export function evaluateBlocklist(domain: string, config: BlocklistConfig): BlocklistDecision {
  const target = domain.trim().toLowerCase().replace(/\.$/, '');
  const base = { policyVersion: config.version };

  for (const entry of config.blockedSuffixes) {
    if (target === entry.suffix || target.endsWith(`.${entry.suffix}`)) {
      return { ...base, blocked: true, category: entry.category, matched: entry.suffix, reason: entry.reason };
    }
  }
  for (const entry of config.blockedExact) {
    if (target === entry.domain) {
      return { ...base, blocked: true, category: entry.category, matched: entry.domain, reason: entry.reason };
    }
  }
  for (const entry of config.blockedLabelPatterns) {
    if (new RegExp(entry.pattern, 'i').test(target)) {
      return { ...base, blocked: true, category: entry.category, matched: entry.pattern, reason: entry.reason };
    }
  }
  return { ...base, blocked: false };
}
