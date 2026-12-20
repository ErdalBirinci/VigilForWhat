import { randomUUID } from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import type { EvidenceEntry } from '@vigil/core';
import { MemoryAuditStore } from '../src/store/memory';
import { getAudit, postAudit, createHarness, createVerifiedQueuedAudit, waitForCompletion, type Harness } from './helpers';

let active: Harness | undefined;

afterEach(async () => {
  if (active) {
    await active.app.close();
    active = undefined;
  }
});

const JSON_HEADERS = { 'content-type': 'application/json' };

class TamperStore extends MemoryAuditStore {
  public tamperEvidence = false;

  override async getEvidence(auditId: string): Promise<EvidenceEntry[]> {
    const entries = await super.getEvidence(auditId);
    if (this.tamperEvidence && entries.length > 0) {
      entries[0] = { ...entries[0]!, responseDigest: 'f'.repeat(64) };
    }
    return entries;
  }
}

describe('Security: target validation (SSRF guard at the API boundary)', () => {
  it('rejects private IPs, localhost, metadata addresses, credentials, ports, paths and reserved suffixes without creating audits', async () => {
    const h = await createHarness();
    active = h;

    const cases: Array<[string, string]> = [
      ['127.0.0.1', 'IP_NOT_ALLOWED'],
      ['http://127.0.0.1/', 'IP_NOT_ALLOWED'],
      ['http://[::1]/', 'IP_NOT_ALLOWED'],
      ['http://169.254.169.254/', 'IP_NOT_ALLOWED'],
      ['http://2130706433/', 'IP_NOT_ALLOWED'],
      ['localhost', 'INVALID_DOMAIN'],
      ['foo.local', 'RESERVED_DOMAIN'],
      ['metadata.google.internal', 'RESERVED_DOMAIN'],
      ['https://acme-corp.com:8443/', 'INVALID_DOMAIN'],
      ['https://user:pass@acme-corp.com/', 'INVALID_DOMAIN'],
      ['http://169.254.169.254/latest/meta-data/', 'INVALID_DOMAIN'],
      ['acme-corp.com/path', 'INVALID_DOMAIN'],
    ];

    for (const [domain, expectedCode] of cases) {
      const response = await postAudit(h.app, { domain });
      expect(response.statusCode, `domain ${domain}`).toBe(400);
      expect(response.json().error.code, `domain ${domain}`).toBe(expectedCode);
    }

    expect(await h.store.listAudits()).toHaveLength(0);
    expect(await h.store.getEvidence('anything')).toHaveLength(0);

    // A valid origin URL is normalised to a bare domain.
    const accepted = await postAudit(h.app, { domain: 'HTTPS://ACME-Corp.COM./' });
    expect(accepted.statusCode).toBe(201);
    expect(accepted.json().audit.domain).toBe('acme-corp.com');
  });

  it('rejects invalid declarations, unsupported modules, extra fields and malformed bodies', async () => {
    const h = await createHarness();
    active = h;

    const invalidBodies: Array<Record<string, unknown>> = [
      { confirmations: { passiveOnly: false, noLegalAdvice: true } },
      { confirmations: { passiveOnly: true } },
      { confirmations: { passiveOnly: true, noLegalAdvice: true, extra: true } },
      { basis: 'because-we-say-so' },
      { modules: ['M1', 'M2'] },
      { modules: ['M2'] },
      { modules: [] },
      { unexpected: 'field' },
    ];
    for (const overrides of invalidBodies) {
      const response = await postAudit(h.app, overrides);
      expect(response.statusCode, JSON.stringify(overrides)).toBe(400);
      expect(response.json().error.code, JSON.stringify(overrides)).toBe('VALIDATION_ERROR');
    }

    const missingConfirmations = await h.app.inject({
      method: 'POST',
      url: '/api/audits',
      headers: JSON_HEADERS,
      payload: JSON.stringify({ domain: 'acme-corp.com', basis: 'owner' }),
    });
    expect(missingConfirmations.statusCode).toBe(400);

    const badJson = await h.app.inject({
      method: 'POST',
      url: '/api/audits',
      headers: JSON_HEADERS,
      payload: '{"domain": ',
    });
    expect(badJson.statusCode).toBe(400);
    expect(badJson.json().error.code).toBe('INVALID_REQUEST');

    const wrongContentType = await h.app.inject({
      method: 'POST',
      url: '/api/audits',
      headers: { 'content-type': 'application/xml' },
      payload: '<domain>acme-corp.com</domain>',
    });
    expect(wrongContentType.statusCode).toBe(415);
    expect(wrongContentType.json().error.code).toBe('UNSUPPORTED_MEDIA_TYPE');

    expect(await h.store.listAudits()).toHaveLength(0);
  });
});

describe('Security: authorisation, blocklist and admin override', () => {
  it('refuses third-party due diligence for M1 in Phase 1', async () => {
    const h = await createHarness();
    active = h;

    const response = await postAudit(h.app, { basis: 'third_party_due_diligence' });
    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('OWNERSHIP_REQUIRED');
    expect(await h.store.listAudits()).toHaveLength(0);
  });

  it('blocks government and healthcare targets and allows a blocklisted target only with a valid admin override and reason', async () => {
    const h = await createHarness();
    active = h;

    const government = await postAudit(h.app, { domain: 'whitehouse.gov' });
    expect(government.statusCode).toBe(403);
    expect(government.json().error).toMatchObject({ code: 'TARGET_BLOCKED', details: { category: 'government' } });

    const healthcare = await postAudit(h.app, { domain: 'city-hospital.org' });
    expect(healthcare.statusCode).toBe(403);
    expect(healthcare.json().error).toMatchObject({ code: 'TARGET_BLOCKED', details: { category: 'healthcare' } });

    const badToken = await postAudit(
      h.app,
      { domain: 'whitehouse.gov' },
      { 'x-admin-override-token': 'wrong-token', 'x-admin-override-reason': 'Court order test' },
    );
    expect(badToken.statusCode).toBe(403);
    expect(badToken.json().error.code).toBe('TARGET_BLOCKED');
    expect(badToken.json().error.message).toContain('not valid');

    const missingReason = await postAudit(h.app, { domain: 'whitehouse.gov' }, { 'x-admin-override-token': 'test-admin-token' });
    expect(missingReason.statusCode).toBe(400);
    expect(missingReason.json().error.code).toBe('OVERRIDE_REASON_REQUIRED');

    expect(await h.store.listAudits()).toHaveLength(0);

    const overrideReason = 'Authorised test override with documented legal basis';
    const allowed = await postAudit(
      h.app,
      { domain: 'whitehouse.gov' },
      { 'x-admin-override-token': 'test-admin-token', 'x-admin-override-reason': overrideReason },
    );
    expect(allowed.statusCode).toBe(201);
    const body = allowed.json();
    expect(body.audit).toMatchObject({
      domain: 'whitehouse.gov',
      status: 'awaiting_verification',
      override: { reason: overrideReason, at: h.clock.iso(), actor: 'admin' },
    });
    // The override does not skip ownership verification.
    expect(body.audit.verification.verifiedAt).toBeUndefined();
    expect(allowed.body).not.toContain('test-admin-token');

    const events = await h.store.listEvents(body.audit.id);
    expect(events.find((event) => event.type === 'audit.created')?.detail).toMatchObject({
      overrideApplied: true,
      overrideReason,
    });
    expect(await h.store.getEvidence(body.audit.id)).toHaveLength(0);

    const report = await h.app.inject({ method: 'GET', url: `/api/audits/${body.audit.id}/report.html` });
    expect(report.statusCode).toBe(409);
  });

  it('does not allow an override when no admin override token is configured', async () => {
    const h = await createHarness({ env: { ADMIN_OVERRIDE_TOKEN: '' } });
    active = h;

    const response = await postAudit(
      h.app,
      { domain: 'whitehouse.gov' },
      { 'x-admin-override-token': 'anything', 'x-admin-override-reason': 'Reason' },
    );
    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('TARGET_BLOCKED');
    expect(await h.store.listAudits()).toHaveLength(0);
  });
});

describe('Security: ownership verification bypass attempts', () => {
  it('keeps an audit blocked until a valid proof is observed and rejects forged request fields', async () => {
    const h = await createHarness();
    active = h;

    // Unknown audit ids cannot be verified.
    const unknown = await h.app.inject({
      method: 'POST',
      url: `/api/audits/${randomUUID()}/verify`,
      headers: JSON_HEADERS,
      payload: JSON.stringify({ method: 'dns_txt' }),
    });
    expect(unknown.statusCode).toBe(404);
    expect(unknown.json().error.code).toBe('AUDIT_NOT_FOUND');

    const created = await postAudit(h.app);
    const createBody = created.json();
    const id = createBody.audit.id as string;
    const challenge = createBody.verification;

    // Extra fields such as verifiedAt/status are rejected by the strict schema.
    for (const payload of [
      { method: 'dns_txt', verifiedAt: h.clock.iso() },
      { method: 'dns_txt', status: 'queued' },
      { method: 'email' },
      {},
    ]) {
      const response = await h.app.inject({
        method: 'POST',
        url: `/api/audits/${id}/verify`,
        headers: JSON_HEADERS,
        payload: JSON.stringify(payload),
      });
      expect(response.statusCode, JSON.stringify(payload)).toBe(400);
      expect(response.json().error.code).toBe('VALIDATION_ERROR');
    }

    // Wrong TXT host and wrong TXT value do not verify the audit.
    h.verification.txtRecords.set('_vigilforwhat.other-domain.com', [challenge.recordValue]);
    const wrongHost = await h.app.inject({
      method: 'POST',
      url: `/api/audits/${id}/verify`,
      headers: JSON_HEADERS,
      payload: JSON.stringify({ method: 'dns_txt' }),
    });
    expect(wrongHost.statusCode).toBe(422);

    h.verification.txtRecords.set(challenge.challengeHost, ['vigilforwhat-verification=vfw_not-the-right-token']);
    const wrongValue = await h.app.inject({
      method: 'POST',
      url: `/api/audits/${id}/verify`,
      headers: JSON_HEADERS,
      payload: JSON.stringify({ method: 'dns_txt' }),
    });
    expect(wrongValue.statusCode).toBe(422);

    // A verification file that does not exist cannot verify either.
    const fileAttempt = await h.app.inject({
      method: 'POST',
      url: `/api/audits/${id}/verify`,
      headers: JSON_HEADERS,
      payload: JSON.stringify({ method: 'well_known_file' }),
    });
    expect(fileAttempt.statusCode).toBe(422);

    const audit = await getAudit(h.app, id);
    expect(audit.status).toBe('awaiting_verification');
    expect(audit.verification.attempts).toBe(3);
    expect(await h.store.getEvidence(id)).toHaveLength(0);
    expect(await h.store.listOwnershipVerifications(id)).toHaveLength(0);
    const eventTypes = (await h.store.listEvents(id)).map((event) => event.type);
    expect(eventTypes).not.toContain('ownership.verified');
    expect(eventTypes).not.toContain('audit.queued');
    expect(eventTypes).not.toContain('audit.started');

    const report = await h.app.inject({ method: 'GET', url: `/api/audits/${id}/report.html` });
    expect(report.statusCode).toBe(409);
    const exported = await h.app.inject({ method: 'GET', url: `/api/audits/${id}/export.json` });
    expect(exported.statusCode).toBe(409);
    const publicVerify = await h.app.inject({ method: 'GET', url: `/api/verify/${id}` });
    expect(publicVerify.json()).toMatchObject({ sealed: false, valid: false, entryCount: 0 });
  });

  it('rejects forged unknown and malformed audit ids on read, report and verify routes', async () => {
    const h = await createHarness();
    active = h;

    const paths = [
      '/api/audits/not-a-uuid',
      `/api/audits/${randomUUID()}`,
      `/api/audits/${randomUUID()}/report.html`,
      `/api/audits/${randomUUID()}/export.json`,
      '/api/audits/not-a-uuid/report.html',
      '/api/audits/not-a-uuid/export.json',
      '/api/verify/not-a-uuid',
      `/api/verify/${randomUUID()}`,
      '/api/audits/not-a-uuid/verification-token',
    ];
    for (const path of paths) {
      const method = path.endsWith('/verification-token') ? 'POST' : 'GET';
      const response = await h.app.inject({ method, url: path });
      expect(response.statusCode, `${method} ${path}`).toBe(404);
      expect(response.json().error.code, `${method} ${path}`).toBe('AUDIT_NOT_FOUND');
    }
  });
});

describe('Security: rate limits', () => {
  it('enforces per-target and per-IP audit creation limits with Retry-After headers', async () => {
    const h = await createHarness({ env: { AUDITS_PER_IP_PER_HOUR: '2', AUDITS_PER_TARGET_PER_HOUR: '1' } });
    active = h;

    const first = await postAudit(h.app, { domain: 'acme-corp.com' });
    expect(first.statusCode).toBe(201);

    const otherIp = await h.app.inject({
      method: 'POST',
      url: '/api/audits',
      remoteAddress: '198.51.100.7',
      headers: JSON_HEADERS,
      payload: JSON.stringify({ domain: 'acme-corp.com', basis: 'owner', confirmations: { passiveOnly: true, noLegalAdvice: true } }),
    });
    expect(otherIp.statusCode).toBe(429);
    expect(otherIp.json().error.code).toBe('RATE_LIMITED');
    expect(otherIp.json().error.details.retryAfterSeconds).toBeGreaterThan(0);
    expect(Number(otherIp.headers['retry-after'])).toBeGreaterThan(0);

    const secondDomain = await postAudit(h.app, { domain: 'beta-corp.com' });
    expect(secondDomain.statusCode).toBe(201);

    const ipLimited = await postAudit(h.app, { domain: 'gamma-corp.com' });
    expect(ipLimited.statusCode).toBe(429);
    expect(ipLimited.json().error.code).toBe('RATE_LIMITED');
    expect(ipLimited.json().error.message).toContain('from this address');

    expect((await h.store.listAudits()).map((audit) => audit.domain).sort()).toEqual(['acme-corp.com', 'beta-corp.com']);

    // After the one-hour window passes, requests are accepted again.
    h.clock.advance(60 * 60 * 1000 + 1000);
    const afterWindow = await h.app.inject({
      method: 'POST',
      url: '/api/audits',
      remoteAddress: '198.51.100.7',
      headers: JSON_HEADERS,
      payload: JSON.stringify({ domain: 'acme-corp.com', basis: 'owner', confirmations: { passiveOnly: true, noLegalAdvice: true } }),
    });
    expect(afterWindow.statusCode).toBe(201);
  });

  it('limits failed ownership verification attempts per audit and resets the window after ten minutes', async () => {
    const h = await createHarness({ env: { VERIFY_ATTEMPTS_PER_10_MIN: '2' } });
    active = h;

    const created = await postAudit(h.app);
    const createBody = created.json();
    const id = createBody.audit.id as string;
    const challenge = createBody.verification;
    const attempt = () =>
      h.app.inject({
        method: 'POST',
        url: `/api/audits/${id}/verify`,
        headers: JSON_HEADERS,
        payload: JSON.stringify({ method: 'dns_txt' }),
      });

    expect((await attempt()).statusCode).toBe(422);
    expect((await attempt()).statusCode).toBe(422);

    const limited = await attempt();
    expect(limited.statusCode).toBe(429);
    expect(limited.json().error.code).toBe('RATE_LIMITED');
    expect(limited.json().error.details.retryAfterSeconds).toBe(600);
    expect(Number(limited.headers['retry-after'])).toBe(600);

    const afterLimit = await getAudit(h.app, id);
    expect(afterLimit.status).toBe('awaiting_verification');
    expect(afterLimit.verification.attempts).toBe(2);
    expect((await h.store.listEvents(id)).filter((event) => event.type === 'ownership.verification_failed')).toHaveLength(2);
    expect(await h.store.getEvidence(id)).toHaveLength(0);

    // After ten minutes the window resets and the correct record verifies the audit.
    h.clock.advance(10 * 60 * 1000 + 1000);
    h.verification.txtRecords.set(challenge.challengeHost, [challenge.recordValue]);
    const verified = await attempt();
    expect(verified.statusCode).toBe(200);

    const done = await waitForCompletion(h, id);
    expect(done.status).toBe('completed');
    expect(done.verification.attempts).toBe(1);
    expect(done.score?.overall).toBe(5);
  });
});

describe('Security: suppression, abuse page and security headers', () => {
  it('records opt-outs from JSON and HTML forms and refuses later audits for suppressed domains', async () => {
    const h = await createHarness();
    active = h;

    const page = await h.app.inject({ method: 'GET', url: '/opt-out' });
    expect(page.statusCode).toBe(200);
    expect(String(page.headers['content-type'])).toContain('text/html');
    expect(page.body).toContain('action="/api/opt-out"');
    expect(page.body).toContain('method="post"');
    expect(page.body).toContain('abuse@vigilforwhat.example');
    expect(page.body).toContain('Report abuse');
    expect(page.body.toLowerCase()).not.toContain('<script');

    const jsonOptOut = await h.app.inject({
      method: 'POST',
      url: '/api/opt-out',
      headers: JSON_HEADERS,
      payload: JSON.stringify({ domain: 'OptOut-JSON.com.', reason: 'Not our domain' }),
    });
    expect(jsonOptOut.statusCode).toBe(200);
    expect(jsonOptOut.json()).toEqual({ ok: true, domain: 'optout-json.com' });
    expect(await h.store.isSuppressed('optout-json.com')).toBe(true);

    const blocked = await postAudit(h.app, { domain: 'optout-json.com' });
    expect(blocked.statusCode).toBe(403);
    expect(blocked.json().error.code).toBe('TARGET_OPTED_OUT');
    expect(await h.store.listAudits()).toHaveLength(0);

    const formOptOut = await h.app.inject({
      method: 'POST',
      url: '/api/opt-out',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: 'domain=Form-OptOut.com&reason=Owner+request',
    });
    expect(formOptOut.statusCode).toBe(200);
    expect(String(formOptOut.headers['content-type'])).toContain('text/html');
    expect(formOptOut.body).toContain('Opt-out recorded');
    expect(formOptOut.body).toContain('form-optout.com');
    expect(await h.store.isSuppressed('form-optout.com')).toBe(true);

    const blockedForm = await postAudit(h.app, { domain: 'form-optout.com' });
    expect(blockedForm.statusCode).toBe(403);
    expect(blockedForm.json().error.code).toBe('TARGET_OPTED_OUT');

    const invalidJson = await h.app.inject({
      method: 'POST',
      url: '/api/opt-out',
      headers: JSON_HEADERS,
      payload: JSON.stringify({ domain: '127.0.0.1' }),
    });
    expect(invalidJson.statusCode).toBe(400);
    expect(invalidJson.json().error.code).toBe('IP_NOT_ALLOWED');
  });

  it('escapes user input in the opt-out HTML page', async () => {
    const h = await createHarness();
    active = h;

    const payload = '<script>alert(1)</script>';
    const response = await h.app.inject({
      method: 'POST',
      url: '/api/opt-out',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: `domain=${encodeURIComponent(payload)}&reason=${encodeURIComponent('"><img src=x onerror=alert(1)>')}`,
    });
    expect(response.statusCode).toBe(400);
    expect(String(response.headers['content-type'])).toContain('text/html');
    expect(response.body).not.toContain(payload);
    expect(response.body).not.toContain('<img src=x');
    expect(response.body).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(response.body).toContain('&quot;&gt;&lt;img src=x onerror=alert(1)&gt;');
    expect(response.body.toLowerCase()).not.toContain('<script');
  });

  it('serves health checks, CORS only for the configured web origin, security headers and JSON errors', async () => {
    const h = await createHarness();
    active = h;

    const health = await h.app.inject({ method: 'GET', url: '/healthz', headers: { origin: 'http://127.0.0.1:3000' } });
    expect(health.statusCode).toBe(200);
    expect(health.json()).toEqual({ status: 'ok', service: 'vigilforwhat-api', time: h.clock.iso() });
    expect(health.headers['access-control-allow-origin']).toBe('http://127.0.0.1:3000');
    expect(health.headers['x-content-type-options']).toBe('nosniff');
    expect(health.headers['referrer-policy']).toBe('no-referrer');
    expect(health.headers['x-frame-options']).toBe('DENY');
    expect(health.headers['cache-control']).toBe('no-store');
    expect(String(health.headers['permissions-policy'])).toContain('camera=()');
    expect(String(health.headers['content-security-policy'])).toContain("default-src 'none'");

    const otherOrigin = await h.app.inject({ method: 'GET', url: '/healthz', headers: { origin: 'https://evil.example' } });
    expect(otherOrigin.statusCode).toBe(200);
    expect(otherOrigin.headers['access-control-allow-origin']).toBeUndefined();

    const notFound = await h.app.inject({ method: 'GET', url: '/no-such-route' });
    expect(notFound.statusCode).toBe(404);
    expect(notFound.json()).toEqual({ error: { code: 'NOT_FOUND', message: 'Route not found.' } });
  });
});

describe('Security: tamper-evident ledger verification', () => {
  it('detects altered evidence, rule version and seal head through the public verify endpoint', async () => {
    const store = new TamperStore();
    const h = await createHarness({ store, fixture: 'strong-domain.json' });
    active = h;

    const { id } = await createVerifiedQueuedAudit(h.app, h.verification, { domain: 'secure-acme.com' });
    const done = await waitForCompletion(h, id);
    expect(done.status).toBe('completed');
    const seal = done.seal!;

    const baseline = await h.app.inject({ method: 'GET', url: `/api/verify/${id}` });
    expect(baseline.statusCode).toBe(200);
    expect(baseline.json()).toMatchObject({ valid: true, ruleVersionMatches: true, errors: [] });

    // Alter one recorded response digest in the chain.
    store.tamperEvidence = true;
    const tamperedEvidence = (await h.app.inject({ method: 'GET', url: `/api/verify/${id}` })).json();
    expect(tamperedEvidence).toMatchObject({ sealed: true, valid: false, ruleVersionMatches: true, headHash: seal.headHash, computedHead: seal.headHash });
    expect(tamperedEvidence.errors.join(' ')).toContain('does not match the entry contents');
    store.tamperEvidence = false;
    const restored = (await h.app.inject({ method: 'GET', url: `/api/verify/${id}` })).json();
    expect(restored.valid).toBe(true);

    // A report rule version that differs from the sealed rule version is invalid.
    await h.store.updateAudit(id, { ruleVersion: 'M1-2020.01.1' });
    const ruleMismatch = (await h.app.inject({ method: 'GET', url: `/api/verify/${id}` })).json();
    expect(ruleMismatch).toMatchObject({
      valid: false,
      ruleVersion: 'M1-2026.12.1',
      reportRuleVersion: 'M1-2020.01.1',
      ruleVersionMatches: false,
      headHash: seal.headHash,
    });
    expect(ruleMismatch.errors.join(' ').toLowerCase()).toContain('rule version');

    // A replaced seal head hash is invalid even if the rule version matches again.
    await h.store.updateAudit(id, {
      ruleVersion: 'M1-2026.12.1',
      seal: { ...seal, headHash: '0'.repeat(64) },
    });
    const headMismatch = (await h.app.inject({ method: 'GET', url: `/api/verify/${id}` })).json();
    expect(headMismatch).toMatchObject({ sealed: true, valid: false, headHash: '0'.repeat(64), computedHead: seal.headHash, ruleVersionMatches: true });
    expect(headMismatch.errors.length).toBeGreaterThan(0);

    // A changed entry count in the seal is invalid as well.
    await h.store.updateAudit(id, {
      ruleVersion: 'M1-2026.12.1',
      seal: { ...seal, entryCount: seal.entryCount - 1 },
    });
    const countMismatch = (await h.app.inject({ method: 'GET', url: `/api/verify/${id}` })).json();
    expect(countMismatch).toMatchObject({ sealed: true, valid: false, sealedEntryCount: seal.entryCount - 1, entryCount: seal.entryCount, ruleVersionMatches: true });
  });
});
