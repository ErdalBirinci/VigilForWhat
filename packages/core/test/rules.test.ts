import { describe, expect, it } from 'vitest';
import { parseRuleSet, parseScoringConfig } from '../src';

const baseRule = `
schemaVersion: 1
moduleId: M1
moduleVersion: "1.0.0"
title: Test
ruleVersion: "v1"
rules:
  - id: M1-ONE
    title: One
    description: Desc
    severity: medium
    weight: 5
    confidence: low
    needsHumanVerification: true
    remediation: Do it
    references:
      - framework: GDPR
        clause: "Art. 32"
`;

describe('rule file loader', () => {
  it('parses a valid rule set', () => {
    const rules = parseRuleSet(baseRule);
    expect(rules.moduleId).toBe('M1');
    expect(rules.rules[0]).toMatchObject({ id: 'M1-ONE', severity: 'medium', weight: 5 });
    expect(rules.rules[0]?.references[0]).toEqual({ framework: 'GDPR', clause: 'Art. 32' });
  });

  it('rejects duplicate ids, missing references, unknown severity and invalid weights', () => {
    const secondRule = `
  - id: M1-ONE
    title: Duplicate
    description: Desc
    severity: low
    weight: 1
    confidence: high
    needsHumanVerification: false
    remediation: Do it
    references:
      - framework: GDPR
        clause: "Art. 32"
`;
    expect(() => parseRuleSet(`${baseRule}${secondRule}`)).toThrow(/Duplicate rule id/);
    expect(() => parseRuleSet(baseRule.replace('confidence: low', 'confidence: certain'))).toThrow();
    expect(() => parseRuleSet(baseRule.replace('weight: 5', 'weight: 101'))).toThrow();
    expect(() =>
      parseRuleSet(baseRule.replace('    references:\n      - framework: GDPR\n        clause: "Art. 32"\n', '    references: []\n')),
    ).toThrow();
    expect(() => parseRuleSet(baseRule.replace('framework: GDPR', 'framework: UNKNOWN_LAW'))).toThrow();
  });

  it('requires a disclaimer and a supported scoring version', () => {
    const valid = `
schemaVersion: 1
version: "s1"
startingScore: 100
maxPenaltyPerRule: once
quickWinsCount: 3
disclaimer: "Not legal advice."
`;
    expect(parseScoringConfig(valid).version).toBe('s1');
    expect(() => parseScoringConfig(valid.replace('Not legal advice.', ''))).toThrow();
    expect(() => parseScoringConfig(valid.replace('schemaVersion: 1', 'schemaVersion: 2'))).toThrow();
    expect(() => parseScoringConfig(valid.replace('maxPenaltyPerRule: once', 'maxPenaltyPerRule: twice'))).toThrow();
  });
});
