import { afterEach, describe, expect, it } from 'vitest';
import { getAudit, postAudit, createHarness, waitForCompletion, type Harness } from './helpers';

let active: Harness | undefined;

afterEach(async () => {
  if (active) {
    await active.app.close();
    active = undefined;
  }
});

const JSON_HEADERS = { 'content-type': 'application/json' };

describe('Phase 1 flow: order -> verify -> audit -> report -> verify', () => {
  it('runs M1 after DNS TXT verification and produces a sealed report, JSON export and valid public verification', async () => {
    const h = await createHarness();
    active = h;

    const created = await postAudit(h.app);
    expect(created.statusCode).toBe(201);
    const createBody = created.json();
    const id = createBody.audit.id as string;
    const challenge = createBody.verification;

    expect(createBody.audit).toMatchObject({
      status: 'awaiting_verification',
      basis: 'owner',
      moduleIds: ['M1'],
      ruleVersion: 'M1-2026.12.1',
      declarations: { confirmPassiveOnly: true, confirmNoLegalAdvice: true },
    });
    expect(createBody.audit.verification.verifiedAt).toBeUndefined();
    expect(challenge.challengeHost).toBe('_vigilforwhat.acme-corp.com');
    expect(challenge.recordType).toBe('TXT');
    expect(challenge.recordValue).toMatch(/^vigilforwhat-verification=vfw_[A-Za-z0-9_-]{16,}$/);
    expect(challenge.token).toMatch(/^vfw_[A-Za-z0-9_-]{16,}$/);
    expect(challenge.fileUrl).toBe('https://acme-corp.com/.well-known/vigilforwhat-verification.txt');
    expect(challenge.expiresAt).toBe('2026-12-23T10:00:00.000Z');

    // Before verification, no report or export is available and the audit is unsealed.
    const preReport = await h.app.inject({ method: 'GET', url: `/api/audits/${id}/report.html` });
    expect(preReport.statusCode).toBe(409);
    expect(preReport.json().error.code).toBe('REPORT_NOT_READY');
    const preExport = await h.app.inject({ method: 'GET', url: `/api/audits/${id}/export.json` });
    expect(preExport.statusCode).toBe(409);
    expect(preExport.json().error.code).toBe('REPORT_NOT_READY');
    const preVerify = await h.app.inject({ method: 'GET', url: `/api/verify/${id}` });
    expect(preVerify.statusCode).toBe(200);
    expect(preVerify.json()).toMatchObject({
      auditId: id,
      domain: 'acme-corp.com',
      sealed: false,
      valid: false,
      headHash: null,
      computedHead: '0'.repeat(64),
      entryCount: 0,
      sealedEntryCount: null,
      ruleVersion: null,
      reportRuleVersion: 'M1-2026.12.1',
      ruleVersionMatches: false,
    });

    // A verification attempt without the published record fails and does not start the audit.
    const failed = await h.app.inject({
      method: 'POST',
      url: `/api/audits/${id}/verify`,
      headers: JSON_HEADERS,
      payload: JSON.stringify({ method: 'dns_txt' }),
    });
    expect(failed.statusCode).toBe(422);
    expect(failed.json().error.code).toBe('VERIFICATION_FAILED');
    expect(failed.json().error.message).toContain('_vigilforwhat.acme-corp.com');

    const afterFail = await getAudit(h.app, id);
    expect(afterFail.status).toBe('awaiting_verification');
    expect(afterFail.verification.attempts).toBe(1);
    expect(afterFail.verification.lastAttemptAt).toBe(h.clock.iso());
    expect(afterFail.verification.lastError).toContain('_vigilforwhat.acme-corp.com');
    expect(await h.store.getEvidence(id)).toHaveLength(0);
    expect((await h.store.listEvents(id)).map((event) => event.type)).not.toContain('audit.started');
    expect((await h.store.listOwnershipVerifications(id))).toHaveLength(0);

    // Publish the TXT record, then verify ownership.
    h.verification.txtRecords.set(challenge.challengeHost, [challenge.recordValue]);
    const verified = await h.app.inject({
      method: 'POST',
      url: `/api/audits/${id}/verify`,
      headers: JSON_HEADERS,
      payload: JSON.stringify({ method: 'dns_txt' }),
    });
    expect(verified.statusCode).toBe(200);
    const verifiedBody = verified.json();
    expect(['queued', 'running', 'completed']).toContain(verifiedBody.audit.status);
    expect(verifiedBody.audit.verification.verifiedAt).toBe(h.clock.iso());
    expect(verifiedBody.audit.verification.method).toBe('dns_txt');
    expect(verifiedBody.audit.verification.token).toBeUndefined();

    const done = await waitForCompletion(h, id);
    expect(done.status).toBe('completed');
    expect(done.completedAt).toBe(h.clock.iso());
    expect(done.findings).toHaveLength(17);
    expect(done.findings?.every((finding) => finding.auditId === id && finding.automated === true)).toBe(true);
    expect(done.score).toMatchObject({ overall: 5, grade: 'F', scoringVersion: 'score-2026.12.1', ruleVersion: 'M1-2026.12.1' });
    expect(done.seal).toMatchObject({ ruleVersion: 'M1-2026.12.1', algorithm: 'sha256' });
    expect(done.seal?.headHash).toMatch(/^[0-9a-f]{64}$/);
    expect(done.verification.token).toBeUndefined();
    expect(done.verification.challengeValue).toBe('');
    expect(done.verification.verifiedAt).toBe(h.clock.iso());
    expect(done.verification.proofHash).toMatch(/^[0-9a-f]{64}$/);

    const entries = await h.store.getEvidence(id);
    expect(entries[0]).toMatchObject({ auditId: id, sequence: 1, module: 'OWNERSHIP', source: 'ownership:dns_txt', ruleVersion: 'M1-2026.12.1' });
    expect(entries[entries.length - 1]?.module).toBe('M1');
    expect(done.seal?.entryCount).toBe(entries.length);

    const ownershipRecords = await h.store.listOwnershipVerifications(id);
    expect(ownershipRecords).toHaveLength(1);
    expect(ownershipRecords[0]).toMatchObject({ auditId: id, domain: 'acme-corp.com', method: 'dns_txt', verifiedAt: h.clock.iso() });
    expect(ownershipRecords[0]?.proofHash).toBe(done.verification.proofHash);
    expect(ownershipRecords[0]?.tokenHash).toMatch(/^[0-9a-f]{64}$/);

    const events = await h.store.listEvents(id);
    const eventTypes = events.map((event) => event.type);
    expect(eventTypes).toEqual(
      expect.arrayContaining([
        'audit.created',
        'ownership.verification_failed',
        'ownership.verified',
        'audit.queued',
        'audit.started',
        'audit.completed',
      ]),
    );
    expect(eventTypes.indexOf('ownership.verified')).toBeLessThan(eventTypes.indexOf('audit.queued'));
    expect(eventTypes.indexOf('audit.queued')).toBeLessThan(eventTypes.indexOf('audit.started'));
    expect(eventTypes.indexOf('audit.started')).toBeLessThan(eventTypes.indexOf('audit.completed'));

    // The plaintext token and challenge value are not retained after successful verification.
    const storedAuditJson = JSON.stringify(done);
    expect(storedAuditJson).not.toContain(challenge.token);
    expect(storedAuditJson).not.toContain(challenge.recordValue);

    // Basic HTML report.
    const report = await h.app.inject({ method: 'GET', url: `/api/audits/${id}/report.html` });
    expect(report.statusCode).toBe(200);
    expect(String(report.headers['content-type'])).toContain('text/html');
    expect(report.headers['x-content-type-options']).toBe('nosniff');
    expect(report.headers['x-frame-options']).toBe('DENY');
    expect(report.headers['cache-control']).toBe('no-store');
    expect(String(report.headers['content-security-policy'])).toContain("default-src 'none'");
    expect(String(report.headers['content-security-policy'])).toContain('style-src');
    expect(String(report.headers['content-security-policy'])).toContain('frame-ancestors');
    expect(report.body).toContain('Email and domain security report');
    expect(report.body).toContain('acme-corp.com');
    expect(report.body).toContain('M1-2026.12.1');
    expect(report.body).toContain('score-value">5<');
    expect(report.body).toContain('Grade F');
    expect(report.body).toContain('What this report cannot see');
    expect(report.body).toContain('Observed at');
    expect(report.body).toContain('Quickest wins');
    expect(report.body).toContain('Evidence appendix');
    expect(report.body).toContain('ownership:dns_txt');
    expect(report.body).toContain(done.seal!.headHash);
    expect(report.body).toContain(`https://verify.vigil.test/verify?id=${id}`);
    expect(report.body).toContain('Domain owner');
    expect(report.body.toLowerCase()).not.toContain('<script');
    expect(report.body).not.toContain(challenge.token);

    // JSON export.
    const exportedResponse = await h.app.inject({ method: 'GET', url: `/api/audits/${id}/export.json` });
    expect(exportedResponse.statusCode).toBe(200);
    expect(String(exportedResponse.headers['content-type'])).toContain('application/json');
    expect(String(exportedResponse.headers['content-disposition'])).toContain(`vigilforwhat-acme-corp.com-${id}.json`);
    const exported = exportedResponse.json();
    expect(exported).toMatchObject({
      format: 'vigilforwhat.report.v1',
      exportedAt: h.clock.iso(),
      verifyUrl: `https://verify.vigil.test/verify?id=${id}`,
      reportUrl: `https://verify.vigil.test/report/${id}`,
    });
    expect(exported.audit.id).toBe(id);
    expect(exported.findings).toHaveLength(17);
    expect(exported.seal).toEqual(done.seal);
    expect(exported.evidence).toHaveLength(entries.length);
    expect(exported.verification).toMatchObject({
      auditId: id,
      sealed: true,
      valid: true,
      algorithm: 'sha256',
      headHash: done.seal!.headHash,
      computedHead: done.seal!.headHash,
      entryCount: entries.length,
      sealedEntryCount: entries.length,
      sealedAt: done.seal!.sealedAt,
      ruleVersion: 'M1-2026.12.1',
      reportRuleVersion: 'M1-2026.12.1',
      ruleVersionMatches: true,
      errors: [],
      checkedAt: h.clock.iso(),
    });
    expect(exportedResponse.body).not.toContain(challenge.token);

    // Public verification page API.
    const verify = await h.app.inject({ method: 'GET', url: `/api/verify/${id}` });
    expect(verify.statusCode).toBe(200);
    const verification = verify.json();
    expect(verification).toMatchObject({
      auditId: id,
      domain: 'acme-corp.com',
      sealed: true,
      valid: true,
      algorithm: 'sha256',
      headHash: done.seal!.headHash,
      computedHead: done.seal!.headHash,
      entryCount: entries.length,
      sealedEntryCount: entries.length,
      sealedAt: done.seal!.sealedAt,
      ruleVersion: 'M1-2026.12.1',
      reportRuleVersion: 'M1-2026.12.1',
      ruleVersionMatches: true,
      errors: [],
      checkedAt: h.clock.iso(),
    });
    expect(verification).not.toHaveProperty('findings');
    expect(verification).not.toHaveProperty('evidence');
    expect(verify.body).not.toContain('findings');
    expect(verify.body).not.toContain(challenge.token);

    // Verification is idempotent after completion; token regeneration is refused.
    const again = await h.app.inject({
      method: 'POST',
      url: `/api/audits/${id}/verify`,
      headers: JSON_HEADERS,
      payload: JSON.stringify({ method: 'dns_txt' }),
    });
    expect(again.statusCode).toBe(200);
    expect(again.json().audit.status).toBe('completed');
    expect(again.json().audit.seal.headHash).toBe(done.seal!.headHash);

    const regenerate = await h.app.inject({ method: 'POST', url: `/api/audits/${id}/verification-token` });
    expect(regenerate.statusCode).toBe(409);
    expect(regenerate.json().error.code).toBe('INVALID_STATE');
  });

  it('verifies ownership with the well-known file for an authorised target and renders a clean report', async () => {
    const h = await createHarness({ fixture: 'strong-domain.json' });
    active = h;

    const created = await postAudit(h.app, { domain: 'secure-acme.com', basis: 'authorised' });
    expect(created.statusCode).toBe(201);
    const createBody = created.json();
    const id = createBody.audit.id as string;
    const challenge = createBody.verification;
    expect(challenge.fileUrl).toBe('https://secure-acme.com/.well-known/vigilforwhat-verification.txt');

    const verifyFile = () =>
      h.app.inject({
        method: 'POST',
        url: `/api/audits/${id}/verify`,
        headers: JSON_HEADERS,
        payload: JSON.stringify({ method: 'well_known_file' }),
      });

    // File missing.
    const missing = await verifyFile();
    expect(missing.statusCode).toBe(422);
    expect(missing.json().error.code).toBe('VERIFICATION_FAILED');

    // File returns 404.
    h.verification.files.set(challenge.fileUrl, { status: 404, body: 'not found' });
    const notFound = await verifyFile();
    expect(notFound.statusCode).toBe(422);
    expect(notFound.json().error.message).toContain('HTTP 404');

    // File returns a wrong value.
    h.verification.files.set(challenge.fileUrl, { status: 200, body: 'vfw_wrong-token\n' });
    const wrong = await verifyFile();
    expect(wrong.statusCode).toBe(422);
    expect(wrong.json().error.message).toContain('did not contain the verification value');

    // Correct token, with surrounding whitespace.
    h.verification.files.set(challenge.fileUrl, { status: 200, body: `  ${challenge.token}\n` });
    const verified = await verifyFile();
    expect(verified.statusCode).toBe(200);
    expect(verified.json().audit.verification.method).toBe('well_known_file');

    const done = await waitForCompletion(h, id);
    expect(done.status).toBe('completed');
    expect(done.basis).toBe('authorised');
    expect(done.findings).toEqual([]);
    expect(done.score).toMatchObject({ overall: 100, grade: 'A' });
    expect(done.verification.method).toBe('well_known_file');
    expect(done.verification.attempts).toBe(4);
    expect(done.verification.lastError).toBeUndefined();

    const entries = await h.store.getEvidence(id);
    expect(entries[0]).toMatchObject({ module: 'OWNERSHIP', source: 'ownership:well_known_file' });
    expect(done.seal?.entryCount).toBe(entries.length);

    const ownershipRecords = await h.store.listOwnershipVerifications(id);
    expect(ownershipRecords).toHaveLength(1);
    expect(ownershipRecords[0]).toMatchObject({ method: 'well_known_file', domain: 'secure-acme.com' });

    const report = await h.app.inject({ method: 'GET', url: `/api/audits/${id}/report.html` });
    expect(report.statusCode).toBe(200);
    expect(report.body).toContain('Authorised by the domain owner');
    expect(report.body).toContain('No findings were observed by the automated rules in scope');
    expect(report.body).toContain('score-value">100<');
    expect(report.body).toContain('Grade A');
    expect(report.body).toContain('File at /.well-known/vigilforwhat-verification.txt');
    expect(report.body.toLowerCase()).not.toContain('<script');

    const exported = await h.app.inject({ method: 'GET', url: `/api/audits/${id}/export.json` });
    expect(exported.statusCode).toBe(200);
    expect(exported.json().findings).toEqual([]);
    expect(exported.json().verification.valid).toBe(true);

    const verifiedPublic = await h.app.inject({ method: 'GET', url: `/api/verify/${id}` });
    expect(verifiedPublic.statusCode).toBe(200);
    expect(verifiedPublic.json()).toMatchObject({ sealed: true, valid: true, ruleVersion: 'M1-2026.12.1', ruleVersionMatches: true, errors: [] });
  });

  it('expires verification tokens, lets the buyer regenerate a token, and rejects the old value', async () => {
    const h = await createHarness();
    active = h;

    const created = await postAudit(h.app);
    const createBody = created.json();
    const id = createBody.audit.id as string;
    const firstChallenge = createBody.verification;

    h.clock.advance(73 * 60 * 60 * 1000);
    const expired = await h.app.inject({
      method: 'POST',
      url: `/api/audits/${id}/verify`,
      headers: JSON_HEADERS,
      payload: JSON.stringify({ method: 'dns_txt' }),
    });
    expect(expired.statusCode).toBe(410);
    expect(expired.json().error.code).toBe('VERIFICATION_TOKEN_EXPIRED');

    // An expired, unverified audit stays unsealed and has no evidence.
    expect(await h.store.getEvidence(id)).toHaveLength(0);

    const regenerated = await h.app.inject({ method: 'POST', url: `/api/audits/${id}/verification-token` });
    expect(regenerated.statusCode).toBe(200);
    const regeneratedBody = regenerated.json();
    const secondChallenge = regeneratedBody.verification;
    expect(secondChallenge.token).not.toBe(firstChallenge.token);
    expect(secondChallenge.recordValue).not.toBe(firstChallenge.recordValue);
    expect(regeneratedBody.audit.status).toBe('awaiting_verification');
    expect(regeneratedBody.audit.verification.attempts).toBe(0);
    expect(regeneratedBody.audit.verification.tokenExpiresAt).toBe(new Date(Date.parse(firstChallenge.expiresAt) + 73 * 60 * 60 * 1000).toISOString());

    h.verification.txtRecords.set(secondChallenge.challengeHost, [firstChallenge.recordValue]);
    const oldValue = await h.app.inject({
      method: 'POST',
      url: `/api/audits/${id}/verify`,
      headers: JSON_HEADERS,
      payload: JSON.stringify({ method: 'dns_txt' }),
    });
    expect(oldValue.statusCode).toBe(422);
    expect(oldValue.json().error.code).toBe('VERIFICATION_FAILED');

    // Both the full record value and the bare token are accepted after a fresh attempt.
    h.verification.txtRecords.set(secondChallenge.challengeHost, [secondChallenge.token]);
    const verified = await h.app.inject({
      method: 'POST',
      url: `/api/audits/${id}/verify`,
      headers: JSON_HEADERS,
      payload: JSON.stringify({ method: 'dns_txt' }),
    });
    expect(verified.statusCode).toBe(200);

    const done = await waitForCompletion(h, id);
    expect(done.status).toBe('completed');
    expect(done.score?.overall).toBe(5);
    expect((await h.store.listEvents(id)).map((event) => event.type)).toContain('ownership.token_regenerated');
  });
});
