import { describe, expect, it } from 'vitest';
import {
  MemoryArtifactStore,
  createEvidenceRecorder,
  scoreFindings,
  verifyLedgerChain,
  type EvidenceEntry,
  type Finding,
  type ScoreResult,
} from '@vigil/core';
import {
  createM1Module,
  loadM1RuleSet,
  loadM1ScoringConfig,
  validateFindingEvidence,
  type M1Context,
  type M1Options,
  type M1Providers,
} from '../src';
import { cloneFixture, createFixtureProviders, loadFixture, type RecordedFixture } from './helpers/fixture-providers';

const OBSERVED_AT = '2026-12-20T10:00:00.000Z';

interface RunResult {
  findings: Finding[];
  score: ScoreResult;
  entries: EvidenceEntry[];
  chain: ReturnType<typeof verifyLedgerChain>;
  seal: ReturnType<ReturnType<typeof createEvidenceRecorder>['seal']>;
  evidenceErrors: string[];
  artifactStore: MemoryArtifactStore;
}

async function runFixture(
  fixture: RecordedFixture,
  domain: string,
  options: M1Options = {},
  providersOverride?: M1Providers,
): Promise<RunResult> {
  const ruleSet = loadM1RuleSet();
  const module = createM1Module({ ruleSet });
  const artifactStore = new MemoryArtifactStore();
  let entryCounter = 0;
  let findingCounter = 0;
  let tick = 0;
  const recorder = createEvidenceRecorder({
    auditId: 'audit-fixture',
    module: 'M1',
    ruleVersion: ruleSet.ruleVersion,
    artifactStore,
    now: () => new Date(Date.parse(OBSERVED_AT) + tick++ * 10),
    idGenerator: () => `ev-${++entryCounter}`,
  });
  const context: M1Context = {
    auditId: 'audit-fixture',
    domain,
    now: () => OBSERVED_AT,
    idGenerator: () => `finding-${++findingCounter}`,
    recordEvidence: async (input) => (await recorder.record(input)).entry.id,
    providers: providersOverride ?? createFixtureProviders(fixture),
    options: { enableSmtpProbe: true, ...options },
  };
  const findings = await module.run(context);
  const score = scoreFindings({ findings, ruleSet, config: loadM1ScoringConfig() });
  const seal = recorder.seal();
  const chain = verifyLedgerChain(recorder.entries, {
    auditId: 'audit-fixture',
    headHash: seal.headHash,
    entryCount: seal.entryCount,
    ruleVersion: ruleSet.ruleVersion,
  });
  const evidenceErrors = validateFindingEvidence(findings, new Set(recorder.entries.map((entry) => entry.id)));
  return { findings, score, entries: recorder.entries, chain, seal, evidenceErrors, artifactStore };
}

function rulesOf(result: RunResult): string[] {
  return result.findings.map((finding) => finding.ruleId).sort();
}

function expectIntegrity(result: RunResult): void {
  expect(result.chain.valid).toBe(true);
  expect(result.chain.errors).toEqual([]);
  expect(result.chain.computedHead).toBe(result.seal.headHash);
  expect(result.evidenceErrors).toEqual([]);
  expect(result.entries.length).toBeGreaterThan(10);
  for (const entry of result.entries) {
    expect(entry.entryHash).toMatch(/^[a-f0-9]{64}$/);
    expect(entry.requestDigest).toMatch(/^[a-f0-9]{64}$/);
    expect(entry.responseDigest).toMatch(/[a-f0-9]{64}$/);
    expect(entry.ruleVersion).toBe(result.seal.ruleVersion);
    expect(entry.source.length).toBeGreaterThan(0);
  }
}

describe('M1 module with recorded fixtures (no network)', () => {
  it('finds the expected issues in the weak domain and seals the evidence chain', async () => {
    const result = await runFixture(loadFixture('weak-domain.json'), 'acme-corp.com');
    expectIntegrity(result);

    const expected = [
      'M1-CAA-MISSING',
      'M1-DANGLING-CNAME',
      'M1-DKIM-NOT-FOUND-COMMON',
      'M1-DMARC-NO-RUA',
      'M1-DMARC-POLICY-NONE',
      'M1-DNSSEC-MISSING',
      'M1-DOMAIN-EXPIRING-SOON',
      'M1-DOMAIN-NOT-LOCKED',
      'M1-MTA-STS-MISSING',
      'M1-MX-CNAME',
      'M1-MX-DANGLING',
      'M1-MX-STARTTLS-MISSING',
      'M1-NS-SINGLE',
      'M1-SPF-ALL-SOFTFAIL',
      'M1-SPF-TOO-MANY-LOOKUPS',
      'M1-SUBDOMAIN-TAKEOVER',
      'M1-TLS-RPT-MISSING',
    ];
    expect(rulesOf(result)).toEqual(expected);
    expect(result.findings).toHaveLength(17);
    expect(result.score.overall).toBe(5);
    expect(result.score.grade).toBe('F');
    expect(result.score.drivers[0]).toMatchObject({ ruleId: 'M1-SUBDOMAIN-TAKEOVER', penalty: 16 });
    expect(result.score.quickWins.map((win) => win.ruleId)).toEqual([
      'M1-SUBDOMAIN-TAKEOVER',
      'M1-DMARC-POLICY-NONE',
      'M1-DOMAIN-EXPIRING-SOON',
    ]);

    const takeover = result.findings.find((finding) => finding.ruleId === 'M1-SUBDOMAIN-TAKEOVER')!;
    expect(takeover).toMatchObject({
      severity: 'high',
      confidence: 'medium',
      needsHumanVerification: true,
      automated: true,
      asset: 'acme-corp.com',
    });
    expect(takeover.message).toContain('potential subdomain takeover');
    expect(takeover.message).toContain('There isn\'t a GitHub Pages site here.');
    expect(takeover.evidenceIds.length).toBe(3);

    const spfLookups = result.findings.find((finding) => finding.ruleId === 'M1-SPF-TOO-MANY-LOOKUPS')!;
    expect(spfLookups.details).toMatchObject({ lookups: 11, limit: 10 });

    const dangling = result.findings.filter((finding) => finding.ruleId === 'M1-DANGLING-CNAME');
    expect(dangling).toHaveLength(1);
    expect(dangling[0]?.message).toContain('ghost.herokuapp.com');

    const dkim = result.findings.find((finding) => finding.ruleId === 'M1-DKIM-NOT-FOUND-COMMON')!;
    expect(dkim.message).toContain('not proof that DKIM is absent');

    // Every finding carries the rule metadata and neutral observation wording.
    const ruleSet = loadM1RuleSet();
    const rules = new Map(ruleSet.rules.map((rule) => [rule.id, rule]));
    for (const finding of result.findings) {
      const rule = rules.get(finding.ruleId)!;
      expect(finding.weight).toBe(rule.weight);
      expect(finding.title).toBe(rule.title);
      expect(finding.remediation).toBe(rule.remediation);
      expect(finding.references).toEqual(rule.references);
      expect(finding.message).toMatch(/^We (observed|did not find|could not|counted|connected|completed|queried)/);
      expect(finding.message.toLowerCase()).not.toContain('violates');
      expect(finding.message.toLowerCase()).not.toContain('illegal');
      expect(finding.observedAt).toBe(OBSERVED_AT);
    }

    // Raw artefacts are stored by hash for DNS answers, headers, policy bodies and certificates.
    const artifactRefs = result.entries.flatMap((entry) => entry.artifacts);
    expect(artifactRefs.length).toBeGreaterThan(result.entries.length);
    for (const ref of artifactRefs) {
      expect(await result.artifactStore.has(ref.hash)).toBe(true);
    }
    const takeoverBody = result.entries
      .filter((entry) => entry.source === 'http:takeover-check')
      .flatMap((entry) => entry.artifacts)
      .find((artifact) => artifact.name === 'candidate-response.body');
    expect(takeoverBody).toBeDefined();
    expect(Buffer.from((await result.artifactStore.get(takeoverBody!.hash))!).toString('utf8')).toContain('GitHub Pages');
  });

  it('reports no findings and a perfect score for the strong fixture', async () => {
    const result = await runFixture(loadFixture('strong-domain.json'), 'secure-acme.com');
    expectIntegrity(result);
    expect(result.findings).toEqual([]);
    expect(result.score.overall).toBe(100);
    expect(result.score.grade).toBe('A');
    expect(result.seal.ruleVersion).toBe('M1-2026.12.1');
    expect(result.seal.entryCount).toBe(result.entries.length);

    const sources = new Set(result.entries.map((entry) => entry.source));
    for (const source of ['dns:spf', 'dns:dkim', 'dns:dmarc', 'dns:mta-sts', 'http:mta-sts', 'dns:dnssec-validator', 'dnssec:validator', 'smtp:starttls', 'rdap']) {
      if (source === 'dns:dnssec-validator') continue;
      expect(sources.has(source)).toBe(true);
    }
  });

  it('reports source unavailable instead of a finding when a source fails', async () => {
    const fixture = cloneFixture(loadFixture('strong-domain.json'), (copy) => {
      copy.unavailable = ['caa:secure-acme.com'];
    });
    const result = await runFixture(fixture, 'secure-acme.com');
    expectIntegrity(result);
    expect(rulesOf(result)).toEqual(['M1-SOURCE-UNAVAILABLE']);
    const finding = result.findings[0]!;
    expect(finding.weight).toBe(0);
    expect(finding.severity).toBe('info');
    expect(finding.needsHumanVerification).toBe(true);
    expect(finding.message).toContain('source unavailable');
    expect(finding.message).toContain('CAA');
    expect(finding.details?.limitations).toMatchObject([{ check: 'CAA' }]);
    expect(result.score.overall).toBe(100);
  });

  it('does not claim a takeover when the candidate fetch is unavailable, and reports the gap', async () => {
    const fixture = cloneFixture(loadFixture('weak-domain.json'), (copy) => {
      copy.unavailable = ['http:https://www.acme-corp.com/'];
    });
    const result = await runFixture(fixture, 'acme-corp.com');
    expectIntegrity(result);
    const rules = rulesOf(result);
    expect(rules).not.toContain('M1-SUBDOMAIN-TAKEOVER');
    expect(rules).toContain('M1-SOURCE-UNAVAILABLE');
    expect(rules).toContain('M1-DANGLING-CNAME');
    const unavailable = result.findings.find((finding) => finding.ruleId === 'M1-SOURCE-UNAVAILABLE')!;
    const limitations = unavailable.details?.limitations as Array<{ check: string; reason: string }>;
    expect(limitations.some((item) => item.check === 'Takeover check (www.acme-corp.com)')).toBe(true);
  });

  it('flags an expiring or invalid MX certificate from the STARTTLS probe', async () => {
    const expiring = cloneFixture(loadFixture('strong-domain.json'), (copy) => {
      const probe = JSON.parse(JSON.stringify(copy.smtp!['mail.secure-acme.com']));
      probe.certificate.daysRemaining = 10;
      copy.smtp!['mail.secure-acme.com'] = probe;
    });
    const expiringResult = await runFixture(expiring, 'secure-acme.com');
    expect(rulesOf(expiringResult)).toEqual(['M1-MX-TLS-EXPIRING']);
    expect(expiringResult.score.overall).toBe(97);

    const invalid = cloneFixture(loadFixture('strong-domain.json'), (copy) => {
      const probe = JSON.parse(JSON.stringify(copy.smtp!['mail.secure-acme.com']));
      probe.certificate.daysRemaining = -3;
      probe.certificate.hostnameValid = false;
      copy.smtp!['mail.secure-acme.com'] = probe;
    });
    const invalidResult = await runFixture(invalid, 'secure-acme.com');
    expect(rulesOf(invalidResult)).toEqual(['M1-MX-TLS-INVALID']);
    expect(invalidResult.findings[0]?.message).toContain('expired');
    expect(invalidResult.findings[0]?.message).toContain('not valid for the MX host name');
    expect(invalidResult.score.overall).toBe(90);
  });
});
