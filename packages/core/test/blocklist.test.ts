import { describe, expect, it } from 'vitest';
import { evaluateBlocklist, getDefaultBlocklist, normalizeDomain, parseBlocklist } from '../src';

describe('normalizeDomain', () => {
  it('accepts public domains and origin URLs', () => {
    expect(normalizeDomain('Acme-Corp.com')).toEqual({ ok: true, domain: 'acme-corp.com' });
    expect(normalizeDomain('  acme-corp.com. ')).toEqual({ ok: true, domain: 'acme-corp.com' });
    expect(normalizeDomain('https://www.Acme-Corp.com/')).toEqual({ ok: true, domain: 'www.acme-corp.com' });
    expect(normalizeDomain('http://acme-corp.co.uk')).toEqual({ ok: true, domain: 'acme-corp.co.uk' });
    expect(normalizeDomain('münchen.de')).toEqual({ ok: true, domain: 'xn--mnchen-3ya.de' });
    expect(normalizeDomain('example.com')).toEqual({ ok: true, domain: 'example.com' });
  });

  it('rejects IP literals, credentials, ports, paths and reserved names', () => {
    expect(normalizeDomain('127.0.0.1')).toMatchObject({ ok: false, code: 'IP_NOT_ALLOWED' });
    expect(normalizeDomain('https://[::1]/')).toMatchObject({ ok: false, code: 'IP_NOT_ALLOWED' });
    expect(normalizeDomain('localhost')).toMatchObject({ ok: false });
    expect(normalizeDomain('app.localhost')).toMatchObject({ ok: false, code: 'RESERVED_DOMAIN' });
    expect(normalizeDomain('printer.local')).toMatchObject({ ok: false, code: 'RESERVED_DOMAIN' });
    expect(normalizeDomain('service.internal')).toMatchObject({ ok: false, code: 'RESERVED_DOMAIN' });
    expect(normalizeDomain('app.example')).toMatchObject({ ok: false, code: 'RESERVED_DOMAIN' });
    expect(normalizeDomain('https://acme-corp.com:8443/')).toMatchObject({ ok: false, code: 'INVALID_DOMAIN' });
    expect(normalizeDomain('https://acme-corp.com/path')).toMatchObject({ ok: false, code: 'INVALID_DOMAIN' });
    expect(normalizeDomain('https://user:pass@acme-corp.com/')).toMatchObject({ ok: false, code: 'INVALID_DOMAIN' });
    expect(normalizeDomain('acme-corp.com/path')).toMatchObject({ ok: false, code: 'INVALID_DOMAIN' });
    expect(normalizeDomain('user@acme-corp.com')).toMatchObject({ ok: false, code: 'INVALID_DOMAIN' });
    expect(normalizeDomain('acme_corp.com')).toMatchObject({ ok: false, code: 'INVALID_DOMAIN' });
    expect(normalizeDomain('-acme.com')).toMatchObject({ ok: false, code: 'INVALID_DOMAIN' });
    expect(normalizeDomain('acme')).toMatchObject({ ok: false, code: 'INVALID_DOMAIN' });
    expect(normalizeDomain('')).toMatchObject({ ok: false, code: 'INVALID_DOMAIN' });
    expect(normalizeDomain('ftp://acme-corp.com')).toMatchObject({ ok: false, code: 'INVALID_DOMAIN' });
  });
});

describe('evaluateBlocklist', () => {
  const blocklist = getDefaultBlocklist();

  it('blocks government, military, healthcare and critical infrastructure targets', () => {
    expect(evaluateBlocklist('whitehouse.gov', blocklist)).toMatchObject({ blocked: true, category: 'government' });
    expect(evaluateBlocklist('service.mod.uk', blocklist)).toMatchObject({ blocked: true, category: 'military' });
    expect(evaluateBlocklist('trust.nhs.uk', blocklist)).toMatchObject({ blocked: true, category: 'healthcare' });
    expect(evaluateBlocklist('city-hospital.org', blocklist)).toMatchObject({ blocked: true, category: 'healthcare' });
    expect(evaluateBlocklist('national-power-grid.com', blocklist)).toMatchObject({
      blocked: true,
      category: 'critical_infrastructure',
    });
    expect(evaluateBlocklist('ministry-of-finance.org', blocklist)).toMatchObject({ blocked: true, category: 'government' });
    expect(evaluateBlocklist('un.org', blocklist)).toMatchObject({ blocked: true, category: 'government' });
  });

  it('allows ordinary company domains', () => {
    expect(evaluateBlocklist('acme-corp.com', blocklist).blocked).toBe(false);
    expect(evaluateBlocklist('modular-systems.io', blocklist).blocked).toBe(false);
    expect(evaluateBlocklist('hospitality-cloud.com', blocklist).blocked).toBe(false);
    expect(evaluateBlocklist('energy-analytics.eu', blocklist).blocked).toBe(false);
  });

  it('parses a custom list and rejects invalid patterns', () => {
    const yaml = `
version: test-1
updatedAt: "2026-01-01"
description: Test list
blockedSuffixes:
  - suffix: example.gov
    category: government
    reason: Test
blockedExact: []
blockedLabelPatterns: []
`;
    expect(evaluateBlocklist('a.example.gov', parseBlocklist(yaml)).blocked).toBe(true);
    expect(() => parseBlocklist(yaml.replace('pattern: []', 'pattern: []'))).not.toThrow();
    expect(() =>
      parseBlocklist(`
version: test-1
updatedAt: "2026-01-01"
description: Test list
blockedSuffixes:
  - suffix: gov
    category: government
    reason: Test
blockedExact: []
blockedLabelPatterns:
  - pattern: "("
    category: government
    reason: Broken
`),
    ).toThrow(/Invalid blocklist pattern/);
  });
});
