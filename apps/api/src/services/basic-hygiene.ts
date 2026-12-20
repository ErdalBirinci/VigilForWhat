import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { loadRuleSetFromFile, type EvidenceRecordInput, type Finding, type RuleDefinition, type RuleSet } from '@vigil/core';
import type { HttpObservation, M1HttpProvider } from '@vigil/m1-email-domain';

const RULES_PATH = fileURLToPath(new URL('../../rules/basic-hygiene.rules.yaml', import.meta.url));
const HYGIENE_SOURCE = 'hygiene:homepage_headers';

const HYGIENE_HEADERS = [
  'strict-transport-security',
  'content-security-policy',
  'x-content-type-options',
  'referrer-policy',
] as const;

let cachedRuleSet: RuleSet | undefined;

export function loadBasicHygieneRuleSet(): RuleSet {
  if (!cachedRuleSet) cachedRuleSet = loadRuleSetFromFile(RULES_PATH);
  return cachedRuleSet;
}

export interface BasicHygieneDeps {
  auditId: string;
  domain: string;
  now: () => string;
  idGenerator: () => string;
  http: M1HttpProvider;
  recordEvidence: (input: EvidenceRecordInput) => Promise<string>;
  ruleSet?: RuleSet;
}

function selectedHeaders(headers: Record<string, string>): Record<string, string | null> {
  const selected: Record<string, string | null> = {};
  for (const name of HYGIENE_HEADERS) {
    const value = headers[name];
    selected[name] = typeof value === 'string' ? value.trim().slice(0, 500) : null;
  }
  return selected;
}

function bodyDigest(observation: HttpObservation): string {
  return createHash('sha256').update(observation.body).digest('hex');
}

/**
 * One ordinary HTTPS GET to the homepage, followed by four response-header observations.
 * Findings use module M2_BASIC, carry weight 0 and are never passed to scoreFindings.
 */
export async function runBasicHygiene(deps: BasicHygieneDeps): Promise<Finding[]> {
  const ruleSet = deps.ruleSet ?? loadBasicHygieneRuleSet();
  const rulesById = new Map<string, RuleDefinition>(ruleSet.rules.map((rule) => [rule.id, rule]));
  const url = `https://${deps.domain}/`;
  const findings: Finding[] = [];

  const addFinding = (ruleId: string, message: string, evidenceId: string, details: Record<string, unknown>): void => {
    const rule = rulesById.get(ruleId);
    if (!rule) throw new Error(`Basic hygiene module tried to emit an unknown rule: ${ruleId}`);
    findings.push({
      id: deps.idGenerator(),
      auditId: deps.auditId,
      moduleId: ruleSet.moduleId,
      ruleId: rule.id,
      title: rule.title,
      severity: rule.severity,
      confidence: rule.confidence,
      needsHumanVerification: rule.needsHumanVerification,
      automated: true,
      weight: rule.weight,
      message,
      asset: url,
      observedAt: deps.now(),
      source: HYGIENE_SOURCE,
      evidenceIds: [evidenceId],
      details: { url, ...details },
      remediation: rule.remediation,
      references: rule.references,
    });
  };

  const result = await deps.http.get(url);
  if (!result.ok) {
    const evidenceId = await deps.recordEvidence({
      source: HYGIENE_SOURCE,
      request: { method: 'GET', url },
      response: { available: false, code: result.code, message: result.message },
    });
    addFinding(
      'M2-BASIC-SOURCE-UNAVAILABLE',
      `The single homepage HTTPS GET did not complete (${result.code}). Basic web hygiene headers could not be observed.`,
      evidenceId,
      { available: false, code: result.code },
    );
    return findings;
  }

  const observation = result.data;
  const headers = selectedHeaders(observation.headers);
  const evidenceId = await deps.recordEvidence({
    source: HYGIENE_SOURCE,
    request: { method: 'GET', url },
    response: {
      available: true,
      status: observation.status,
      finalUrl: observation.url,
      redirectChain: observation.redirectChain,
      headers,
      bodySha256: bodyDigest(observation),
    },
  });

  if (!headers['strict-transport-security']) {
    addFinding(
      'M2-BASIC-HSTS',
      `The homepage response (HTTP ${observation.status}) did not include a Strict-Transport-Security header.`,
      evidenceId,
      { status: observation.status, headerPresent: false },
    );
  }

  if (!headers['content-security-policy']) {
    addFinding(
      'M2-BASIC-CSP',
      `The homepage response (HTTP ${observation.status}) did not include a Content-Security-Policy header.`,
      evidenceId,
      { status: observation.status, headerPresent: false },
    );
  }

  const xcto = headers['x-content-type-options'];
  if (!xcto || xcto.toLowerCase() !== 'nosniff') {
    addFinding(
      'M2-BASIC-XCTO',
      xcto
        ? `The homepage response (HTTP ${observation.status}) sent an X-Content-Type-Options header that is not nosniff.`
        : `The homepage response (HTTP ${observation.status}) did not include an X-Content-Type-Options header.`,
      evidenceId,
      { status: observation.status, headerPresent: Boolean(xcto), expected: 'nosniff' },
    );
  }

  if (!headers['referrer-policy']) {
    addFinding(
      'M2-BASIC-REFERRER',
      `The homepage response (HTTP ${observation.status}) did not include a Referrer-Policy header.`,
      evidenceId,
      { status: observation.status, headerPresent: false },
    );
  }

  return findings;
}
