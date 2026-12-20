import { readFileSync } from 'node:fs';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';

const serviceSchema = z
  .object({
    id: z.string().min(1),
    name: z.string().min(1),
    cnameSuffixes: z.array(z.string().min(1)).default([]),
    cnameRegexes: z.array(z.string().min(1)).default([]),
    fingerprints: z.array(z.string().min(1)).min(1),
  })
  .strict();

const listSchema = z
  .object({
    version: z.string().min(1),
    sourceNote: z.string().min(1),
    services: z.array(serviceSchema).min(1),
  })
  .strict();

export type TakeoverService = z.infer<typeof serviceSchema>;

export interface TakeoverFingerprintList {
  version: string;
  sourceNote: string;
  services: TakeoverService[];
}

export function parseTakeoverFingerprints(yamlText: string): TakeoverFingerprintList {
  const parsed = listSchema.parse(parseYaml(yamlText) as unknown);
  for (const service of parsed.services) {
    for (const regex of service.cnameRegexes) new RegExp(regex, 'i');
  }
  return parsed;
}

let cached: TakeoverFingerprintList | undefined;

export function getDefaultTakeoverFingerprints(): TakeoverFingerprintList {
  if (!cached) {
    cached = parseTakeoverFingerprints(readFileSync(new URL('../data/takeover-fingerprints.yaml', import.meta.url), 'utf8'));
  }
  return cached;
}

/** Matches a CNAME chain (targets in order) against configured service suffixes and patterns. */
export function matchTakeoverService(targets: string[], list: TakeoverFingerprintList): TakeoverService | undefined {
  const normalized = targets.map((target) => target.trim().toLowerCase().replace(/\.$/, '')).filter(Boolean);
  for (const service of list.services) {
    for (const target of normalized) {
      for (const suffix of service.cnameSuffixes) {
        const cleanSuffix = suffix.toLowerCase().replace(/\.$/, '');
        if (target === cleanSuffix || target.endsWith(`.${cleanSuffix}`)) return service;
      }
      for (const regex of service.cnameRegexes) {
        if (new RegExp(regex, 'i').test(target)) return service;
      }
    }
  }
  return undefined;
}

/** Returns the configured fingerprint string found in the body, case-insensitively. */
export function findUnclaimedFingerprint(body: string, service: TakeoverService): string | undefined {
  const lower = body.toLowerCase();
  return service.fingerprints.find((fingerprint) => lower.includes(fingerprint.toLowerCase()));
}
