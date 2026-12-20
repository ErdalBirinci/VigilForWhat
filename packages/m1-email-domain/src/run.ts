import type { Finding, FindingDraft, RuleDefinition, RuleSet } from '@vigil/core';
import type { M1Context, M1Limitation, M1Run } from './types';

export function createM1Run(context: M1Context, ruleSet: RuleSet): M1Run {
  const rulesById = new Map<string, RuleDefinition>(ruleSet.rules.map((rule) => [rule.id, rule]));
  const findings: Finding[] = [];
  const limitations: M1Limitation[] = [];

  const addFinding = (draft: FindingDraft): Finding => {
    const rule = rulesById.get(draft.ruleId);
    if (!rule) throw new Error(`M1 module tried to emit an unknown rule: ${draft.ruleId}`);
    const finding: Finding = {
      id: context.idGenerator(),
      auditId: context.auditId,
      moduleId: ruleSet.moduleId,
      ruleId: rule.id,
      title: rule.title,
      severity: rule.severity,
      confidence: draft.confidence ?? rule.confidence,
      needsHumanVerification: draft.needsHumanVerification ?? rule.needsHumanVerification,
      automated: true,
      weight: rule.weight,
      message: draft.message,
      asset: draft.asset ?? context.domain,
      observedAt: context.now(),
      source: draft.source,
      evidenceIds: draft.evidenceIds ?? [],
      details: draft.details,
      remediation: rule.remediation,
      references: rule.references,
    };
    findings.push(finding);
    return finding;
  };

  const recordEvidence: M1Run['recordEvidence'] = (source, request, response, artifacts) =>
    context.recordEvidence({ source, request, response, artifacts });

  const recordJson: M1Run['recordJson'] = (source, request, response) =>
    recordEvidence(source, request, response, [
      {
        name: 'observation.json',
        mediaType: 'application/json',
        content: JSON.stringify(response, null, 2),
      },
    ]);

  return {
    context,
    domain: context.domain,
    ruleSet,
    rulesById,
    findings,
    limitations,
    addFinding,
    addLimitation(check, reason, evidenceId) {
      limitations.push({ check, reason, evidenceId });
    },
    recordEvidence,
    recordJson,
  };
}

/** Adds one informational finding that lists every source that could not be checked. */
export function finalizeM1Run(run: M1Run): void {
  if (run.limitations.length === 0) return;
  if (!run.rulesById.has('M1-SOURCE-UNAVAILABLE')) return;
  const distinct = [...new Set(run.limitations.map((item) => `${item.check}: ${item.reason}`))];
  const evidenceIds = [...new Set(run.limitations.map((item) => item.evidenceId).filter((id): id is string => Boolean(id)))];
  run.addFinding({
    ruleId: 'M1-SOURCE-UNAVAILABLE',
    source: 'audit-runner',
    evidenceIds,
    message: `We could not complete ${run.limitations.length} check observation(s) at ${run.context.now()} because a public source did not answer or a safety limit was reached. These checks are reported as source unavailable, not as passed or failed: ${distinct.join('; ')}.`,
    details: { limitations: run.limitations },
  });
}

export function validateFindingEvidence(findings: Finding[], knownEvidenceIds: Set<string>): string[] {
  const errors: string[] = [];
  for (const finding of findings) {
    if (finding.evidenceIds.length === 0) {
      errors.push(`Finding ${finding.id} (${finding.ruleId}) has no evidence entry`);
    }
    for (const evidenceId of finding.evidenceIds) {
      if (!knownEvidenceIds.has(evidenceId)) {
        errors.push(`Finding ${finding.id} (${finding.ruleId}) references unknown evidence entry ${evidenceId}`);
      }
    }
    if (finding.weight < 0) errors.push(`Finding ${finding.id} has a negative weight`);
    if (!finding.message.trim()) errors.push(`Finding ${finding.id} has an empty message`);
  }
  return errors;
}
