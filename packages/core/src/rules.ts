import { readFileSync } from 'node:fs';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import { FRAMEWORKS, type RuleSet, type ScoringConfig } from './types';

const referenceSchema = z
  .object({
    framework: z.enum(FRAMEWORKS),
    clause: z.string().trim().min(1),
    note: z.string().trim().min(1).optional(),
  })
  .strict();

const ruleSchema = z
  .object({
    id: z.string().regex(/^[A-Z0-9]+(?:-[A-Z0-9]+)+$/, 'Rule ids use uppercase letters, digits and hyphens'),
    title: z.string().trim().min(1),
    description: z.string().trim().min(1),
    severity: z.enum(['critical', 'high', 'medium', 'low', 'info']),
    weight: z.number().min(0).max(100),
    confidence: z.enum(['high', 'medium', 'low']),
    needsHumanVerification: z.boolean(),
    remediation: z.string().trim().min(1),
    references: z.array(referenceSchema).min(1),
    tags: z.array(z.string().trim().min(1)).optional(),
  })
  .strict();

const ruleSetSchema = z
  .object({
    schemaVersion: z.literal(1),
    moduleId: z.string().regex(/^[A-Z][A-Z0-9_]*$/),
    moduleVersion: z.string().trim().min(1),
    title: z.string().trim().min(1),
    ruleVersion: z.string().trim().min(1),
    rules: z.array(ruleSchema).min(1),
  })
  .strict();

const scoringConfigSchema = z
  .object({
    schemaVersion: z.literal(1),
    version: z.string().trim().min(1),
    startingScore: z.number().min(0).max(100),
    maxPenaltyPerRule: z.literal('once'),
    quickWinsCount: z.number().int().min(0).max(20),
    disclaimer: z.string().trim().min(1),
    frameworkNotes: z.partialRecord(z.enum(FRAMEWORKS), z.string().trim().min(1)).default({}),
  })
  .strict();

export function parseRuleSet(yamlText: string): RuleSet {
  const raw: unknown = parseYaml(yamlText);
  const parsed = ruleSetSchema.parse(raw);
  const seen = new Set<string>();
  for (const rule of parsed.rules) {
    if (seen.has(rule.id)) throw new Error(`Duplicate rule id: ${rule.id}`);
    seen.add(rule.id);
  }
  return parsed as RuleSet;
}

export function parseScoringConfig(yamlText: string): ScoringConfig {
  const raw: unknown = parseYaml(yamlText);
  return scoringConfigSchema.parse(raw) as ScoringConfig;
}

export function loadRuleSetFromFile(filePath: string): RuleSet {
  return parseRuleSet(readFileSync(filePath, 'utf8'));
}

export function loadScoringConfigFromFile(filePath: string): ScoringConfig {
  return parseScoringConfig(readFileSync(filePath, 'utf8'));
}
