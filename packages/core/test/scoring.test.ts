import { describe, expect, it } from 'vitest';
import { parseRuleSet, parseScoringConfig, scoreFindings, type Finding, type RuleSet, type ScoringConfig } from '../src';

const ruleSetYaml = `
schemaVersion: 1
moduleId: M1
moduleVersion: "1.0.0"
title: Test module
ruleVersion: "rules-1"
rules:
  - id: M1-RULE-A
    title: Rule A
    description: First test rule
    severity: high
    weight: 20
    confidence: high
    needsHumanVerification: false
    remediation: Fix A
    references:
      - framework: NIS2
        clause: "Art. 21(2)(j)"
  - id: M1-RULE-B
    title: Rule B
    description: Second test rule
    severity: low
    weight: 5
    confidence: medium
    needsHumanVerification: true
    remediation: Fix B
    references:
      - framework: DORA
        clause: "Art. 9"
  - id: M1-RULE-C
    title: Rule C
    description: Informational rule
    severity: info
    weight: 0
    confidence: low
    needsHumanVerification: true
    remediation: No action
    references:
      - framework: ISO_27001
        clause: "A.5.7"
`;

const scoringYaml = `
schemaVersion: 1
version: "score-1"
startingScore: 100
maxPenaltyPerRule: once
quickWinsCount: 2
disclaimer: "Scores are heuristics."
frameworkNotes:
  NIS2: "NIS2 mapping note."
`;

function finding(ruleId: string, id: string): Finding {
  return {
    id,
    moduleId: 'M1',
    ruleId,
    title: 'T',
    severity: 'high',
    confidence: 'high',
    needsHumanVerification: false,
    automated: true,
    weight: 10,
    message: 'We observed X.',
    asset: 'acme-corp.com',
    observedAt: '2026-12-20T10:00:00.000Z',
    source: 'test',
    evidenceIds: [],
    remediation: 'Fix',
    references: [],
  };
}

describe('scoreFindings', () => {
  it('applies each rule weight once and keeps finding counts visible', () => {
    const ruleSet: RuleSet = parseRuleSet(ruleSetYaml);
    const config: ScoringConfig = parseScoringConfig(scoringYaml);
    const result = scoreFindings({
      findings: [finding('M1-RULE-A', 'f1'), finding('M1-RULE-A', 'f2'), finding('M1-RULE-B', 'f3')],
      ruleSet,
      config,
    });

    expect(result.overall).toBe(75);
    expect(result.grade).toBe('C');
    expect(result.scoringVersion).toBe('score-1');
    expect(result.ruleVersion).toBe('rules-1');
    expect(result.drivers.map((d) => [d.ruleId, d.penalty, d.findingCount])).toEqual([
      ['M1-RULE-A', 20, 2],
      ['M1-RULE-B', 5, 1],
    ]);
    expect(result.quickWins.map((q) => q.ruleId)).toEqual(['M1-RULE-A', 'M1-RULE-B']);
    expect(result.quickWins[0]?.remediation).toBe('Fix A');

    const nis2 = result.frameworks.find((f) => f.framework === 'NIS2');
    expect(nis2).toMatchObject({ score: 80, penalty: 20, mappedRuleCount: 1, findingCount: 2 });
    expect(nis2?.note).toBe('NIS2 mapping note.');
    const iso = result.frameworks.find((f) => f.framework === 'ISO_27001');
    expect(iso).toMatchObject({ score: 100, mappedRuleCount: 1, findingCount: 0 });
    expect(result.frameworks.some((f) => f.framework === 'GDPR')).toBe(false);
    expect(result.disclaimer).toContain('not a legal conclusion');
  });

  it('never drops below zero and includes informational findings without penalty', () => {
    const ruleSet: RuleSet = { ...parseRuleSet(ruleSetYaml) };
    ruleSet.rules[0]!.weight = 150;
    const config: ScoringConfig = { ...parseScoringConfig(scoringYaml), startingScore: 100 };
    const result = scoreFindings({
      findings: [finding('M1-RULE-A', 'f1'), finding('M1-RULE-C', 'f2')],
      ruleSet,
      config,
    });
    expect(result.overall).toBe(0);
    expect(result.grade).toBe('F');
    expect(result.drivers.map((d) => d.ruleId)).toEqual(['M1-RULE-A', 'M1-RULE-C']);
    expect(result.quickWins.map((q) => q.ruleId)).toEqual(['M1-RULE-A']);
  });

  it('rejects findings that do not belong to the rule set', () => {
    const ruleSet = parseRuleSet(ruleSetYaml);
    const config = parseScoringConfig(scoringYaml);
    expect(() => scoreFindings({ findings: [finding('M1-UNKNOWN', 'f1')], ruleSet, config })).toThrow(/unknown rule/);
    expect(() =>
      scoreFindings({ findings: [{ ...finding('M1-RULE-A', 'f1'), moduleId: 'M2' }], ruleSet, config }),
    ).toThrow(/expected M1/);
  });
});
