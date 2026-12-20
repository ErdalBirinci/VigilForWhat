import { fileURLToPath } from 'node:url';
import { loadRuleSetFromFile, loadScoringConfigFromFile, type RuleSet, type ScoringConfig } from '@vigil/core';

export const M1_RULES_PATH = fileURLToPath(new URL('../rules/m1.rules.yaml', import.meta.url));
export const M1_SCORING_PATH = fileURLToPath(new URL('../rules/scoring.yaml', import.meta.url));

export function loadM1RuleSet(): RuleSet {
  return loadRuleSetFromFile(M1_RULES_PATH);
}

export function loadM1ScoringConfig(): ScoringConfig {
  return loadScoringConfigFromFile(M1_SCORING_PATH);
}
