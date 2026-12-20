import {
  FRAMEWORK_LABELS,
  FRAMEWORKS,
  type Finding,
  type Framework,
  type QuickWin,
  type RuleDefinition,
  type RuleSet,
  type ScoreDriver,
  type ScoreFramework,
  type ScoreResult,
  type ScoringConfig,
} from './types';

function clampScore(value: number): number {
  return Math.max(0, Math.min(100, Math.round(value)));
}

function gradeFor(score: number): ScoreResult['grade'] {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 60) return 'D';
  return 'F';
}

export interface ScoreFindingsInput {
  findings: Finding[];
  ruleSet: RuleSet;
  config: ScoringConfig;
}

/**
 * Transparent scoring: start at the configured baseline and subtract each rule's weight once.
 * A rule that fires for several assets lowers the score once, but the finding count stays visible.
 */
export function scoreFindings(input: ScoreFindingsInput): ScoreResult {
  const { findings, ruleSet, config } = input;
  const rulesById = new Map<string, RuleDefinition>(ruleSet.rules.map((rule) => [rule.id, rule]));

  const grouped = new Map<string, { rule: RuleDefinition; findings: Finding[] }>();
  for (const finding of findings) {
    if (finding.moduleId !== ruleSet.moduleId) {
      throw new Error(`Finding ${finding.id} belongs to module ${finding.moduleId}, expected ${ruleSet.moduleId}`);
    }
    const rule = rulesById.get(finding.ruleId);
    if (!rule) throw new Error(`Finding ${finding.id} references unknown rule ${finding.ruleId}`);
    const group = grouped.get(rule.id);
    if (group) group.findings.push(finding);
    else grouped.set(rule.id, { rule, findings: [finding] });
  }

  const drivers: ScoreDriver[] = [...grouped.values()]
    .map(({ rule, findings: ruleFindings }) => ({
      ruleId: rule.id,
      title: rule.title,
      severity: rule.severity,
      penalty: rule.weight,
      findingCount: ruleFindings.length,
    }))
    .sort((a, b) => b.penalty - a.penalty || a.ruleId.localeCompare(b.ruleId));

  const totalPenalty = drivers.reduce((sum, driver) => sum + driver.penalty, 0);
  const overall = clampScore(config.startingScore - totalPenalty);

  const quickWins: QuickWin[] = drivers
    .filter((driver) => driver.penalty > 0)
    .slice(0, config.quickWinsCount)
    .map((driver) => ({
      ...driver,
      remediation: rulesById.get(driver.ruleId)?.remediation ?? '',
    }));

  const frameworks: ScoreFramework[] = FRAMEWORKS.flatMap((framework: Framework) => {
    const mappedRules = ruleSet.rules.filter((rule) => rule.references.some((ref) => ref.framework === framework));
    if (mappedRules.length === 0) return [];
    const mappedIds = mappedRules.map((rule) => rule.id);
    const contributing = mappedIds.filter((id) => grouped.has(id));
    const penalty = contributing.reduce((sum, id) => sum + (rulesById.get(id)?.weight ?? 0), 0);
    const findingCount = contributing.reduce((sum, id) => sum + (grouped.get(id)?.findings.length ?? 0), 0);
    return [
      {
        framework,
        label: FRAMEWORK_LABELS[framework],
        score: clampScore(config.startingScore - penalty),
        penalty,
        mappedRuleCount: mappedRules.length,
        findingCount,
        ruleIds: contributing,
        note:
          config.frameworkNotes[framework] ??
          'Reference mapping only. This is not a legal conclusion, certification or statement of conformance.',
      },
    ];
  });

  return {
    overall,
    grade: gradeFor(overall),
    startingScore: config.startingScore,
    scoringVersion: config.version,
    ruleVersion: ruleSet.ruleVersion,
    modules: [
      {
        moduleId: ruleSet.moduleId,
        score: overall,
        penalty: totalPenalty,
        findingCount: findings.length,
      },
    ],
    frameworks,
    drivers,
    quickWins,
    disclaimer: `${config.disclaimer} Framework mappings are reference aids only and are not a legal conclusion, certification or statement of conformance.`,
  };
}
