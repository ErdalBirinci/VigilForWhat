import { describe, expect, it } from 'vitest';
import {
  countDirectLookupTerms,
  findUnclaimedFingerprint,
  getDirectAll,
  getDefaultTakeoverFingerprints,
  loadM1RuleSet,
  loadM1ScoringConfig,
  matchTakeoverService,
  parseDkimRecord,
  parseDmarc,
  parseMtaStsPolicy,
  parseSpf,
  parseTlsRpt,
  isDmarcRecord,
  isSpfRecord,
  isTlsRptRecord,
} from '../src';

describe('SPF parser', () => {
  it('parses mechanisms, qualifiers, CIDR lengths and modifiers', () => {
    const parsed = parseSpf(
      'v=spf1 include:_spf.example.com ip4:198.51.100.0/24 ip6:2001:db8::/32 a mx:mail.example.com/24 ptr exists:%{i}._spf.example.com redirect=_spf2.example.com ~all',
    );
    expect(parsed.errors).toEqual([]);
    expect(parsed.terms.map((term) => term.name)).toEqual(['include', 'ip4', 'ip6', 'a', 'mx', 'ptr', 'exists', 'all']);
    expect(parsed.terms[0]).toMatchObject({ name: 'include', value: '_spf.example.com', qualifier: '+' });
    expect(parsed.terms[1]).toMatchObject({ name: 'ip4', value: '198.51.100.0', cidr4: 24 });
    expect(parsed.terms[2]).toMatchObject({ name: 'ip6', value: '2001:db8::', cidr6: 32 });
    expect(parsed.terms[4]).toMatchObject({ name: 'mx', value: 'mail.example.com', cidr4: 24 });
    expect(parsed.terms[5]).toMatchObject({ name: 'ptr' });
    expect(parsed.terms[6]).toMatchObject({ name: 'exists', value: '%{i}._spf.example.com' });
    expect(parsed.terms[7]).toMatchObject({ name: 'all', qualifier: '~' });
    expect(parsed.redirect).toBe('_spf2.example.com');
    expect(countDirectLookupTerms(parsed)).toBe(6);
    expect(getDirectAll(parsed)).toEqual({ qualifier: '~', raw: '~all' });
  });

  it('handles qualifier forms and reports syntax errors', () => {
    expect(parseSpf('v=spf1 +all').terms[0]).toMatchObject({ name: 'all', qualifier: '+' });
    expect(parseSpf('v=spf1 ?all').terms[0]).toMatchObject({ qualifier: '?' });
    expect(parseSpf('v=spf1 -all').errors).toEqual([]);
    expect(parseSpf('v=spf1').errors).toEqual([]);

    const bad = parseSpf('v=spf1 ip4:999.1.1.1 ip4:198.51.100.1/33 include:bad_domain? redirect= foo=bar +redirect=x.example.com bogus');
    expect(bad.errors.length).toBeGreaterThanOrEqual(5);
    expect(bad.errors.join(' | ')).toContain('invalid ip4 address');
    expect(bad.errors.join(' | ')).toContain('CIDR');
    expect(bad.errors.join(' | ')).toContain('unknown mechanism');
    expect(isSpfRecord('v=spf1 -all')).toBe(true);
    expect(isSpfRecord('spf2.0/pra')).toBe(false);
  });

  it('parses dual CIDR forms used with a and mx', () => {
    expect(parseSpf('v=spf1 a//64 mx/24/64 -all').terms).toMatchObject([
      { name: 'a', cidr6: 64 },
      { name: 'mx', cidr4: 24, cidr6: 64 },
      { name: 'all', qualifier: '-' },
    ]);
    expect(parseSpf('v=spf1 a//64 mx/24/64 -all').errors).toEqual([]);
  });
});

describe('DMARC parser', () => {
  it('parses a full valid record', () => {
    const record = parseDmarc(
      'v=DMARC1; p=reject; sp=quarantine; pct=50; rua=mailto:dmarc@example.com,https://reports.example.com/dmarc; ruf=mailto:forensics@example.com; adkim=s; aspf=r; fo=1; ri=86400',
    );
    expect(record.valid).toBe(true);
    expect(record.policy).toBe('reject');
    expect(record.subdomainPolicy).toBe('quarantine');
    expect(record.pct).toBe(50);
    expect(record.rua).toEqual(['mailto:dmarc@example.com', 'https://reports.example.com/dmarc']);
    expect(record.ruf).toEqual(['mailto:forensics@example.com']);
    expect(record.adkim).toBe('s');
    expect(record.aspf).toBe('r');
  });

  it('accepts a minimal record without rua or ruf', () => {
    const record = parseDmarc('v=DMARC1; p=none');
    expect(record.valid).toBe(true);
    expect(record.policy).toBe('none');
    expect(record.pct).toBe(100);
    expect(record.rua).toEqual([]);
    expect(record.ruf).toEqual([]);
  });

  it('reports invalid records', () => {
    expect(parseDmarc('v=DMARC1; p=block').valid).toBe(false);
    expect(parseDmarc('v=DMARC1; p=reject; pct=150').errors.join(' ')).toContain('pct');
    expect(parseDmarc('p=reject; v=DMARC1').errors.join(' ')).toContain('first tag');
    expect(parseDmarc('v=DMARC1; p=reject; p=quarantine').errors.join(' ')).toContain('Duplicate tag');
    expect(parseDmarc('v=DMARC1').errors.join(' ')).toContain('Missing required p tag');
    expect(parseDmarc('v=DMARC1; p=reject; rua=not-a-uri').errors.join(' ')).toContain('Invalid rua URI');
    expect(isDmarcRecord('v=DMARC1; p=none')).toBe(true);
    expect(isDmarcRecord('p=none; v=DMARC1')).toBe(true);
    expect(isDmarcRecord('v=spf1 -all')).toBe(false);
  });
});

describe('MTA-STS policy parser', () => {
  it('parses a valid enforce policy with CRLF and wildcard mx', () => {
    const policy = parseMtaStsPolicy(
      'version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\nmx: *.backup.example.com\r\nmax_age: 604800\r\n',
    );
    expect(policy.valid).toBe(true);
    expect(policy.mode).toBe('enforce');
    expect(policy.mx).toEqual(['mail.example.com', '*.backup.example.com']);
    expect(policy.maxAge).toBe(604800);
  });

  it('reports missing and invalid fields', () => {
    expect(parseMtaStsPolicy('version: STSv1\nmode: testing\nmx: mail.example.com\nmax_age: 86400').valid).toBe(true);
    expect(parseMtaStsPolicy('version: STSv1\nmode: strict\nmx: mail.example.com\nmax_age: 86400').errors.join(' ')).toContain('mode');
    expect(parseMtaStsPolicy('version: STSv1\nmode: enforce\nmx: mail.example.com\nmax_age: 999999999').errors.join(' ')).toContain('max_age');
    expect(parseMtaStsPolicy('version: STSv1\nmode: enforce\nmax_age: 86400').errors.join(' ')).toContain('mx');
    expect(parseMtaStsPolicy('version: STSv1\nmode: enforce\nmx: bad host\nmax_age: 86400').errors.join(' ')).toContain('Invalid mx');
    expect(parseMtaStsPolicy('version: STSv1\nversion: STSv1\nmode: enforce\nmx: mail.example.com\nmax_age: 86400').errors.join(' ')).toContain('more than once');
    expect(parseMtaStsPolicy('').valid).toBe(false);
    expect(parseMtaStsPolicy('version: STSv1\nmode: enforce\nmx: mail.example.com\nmax_age: 86400').errors).toEqual([]);
  });
});

describe('DKIM, TLS-RPT and BIMI parsers', () => {
  it('parses valid, revoked and malformed DKIM records', () => {
    const valid = parseDkimRecord('v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A');
    expect(valid).toMatchObject({ valid: true, revoked: false, keyType: 'rsa' });
    const revoked = parseDkimRecord('v=DKIM1; k=rsa; p=');
    expect(revoked).toMatchObject({ revoked: true, valid: false, errors: [] });
    const missing = parseDkimRecord('v=DKIM1; k=rsa');
    expect(missing.valid).toBe(false);
    expect(missing.errors.join(' ')).toContain('Missing p');
    expect(parseDkimRecord('v=DKIM1; p=not base64!!').valid).toBe(false);
    expect(parseDkimRecord('v=DKIM2; p=AAAA').valid).toBe(false);
  });

  it('parses valid and invalid TLS-RPT records', () => {
    expect(parseTlsRpt('v=TLSRPTv1; rua=mailto:tlsrpt@example.com')).toMatchObject({ valid: true, rua: ['mailto:tlsrpt@example.com'] });
    expect(parseTlsRpt('v=TLSRPTv1; rua=https://tls.example.com/report').valid).toBe(true);
    expect(parseTlsRpt('v=TLSRPTv1').errors.join(' ')).toContain('Missing rua');
    expect(parseTlsRpt('v=TLSRPTv1; rua=ftp://example.com').valid).toBe(false);
    expect(isTlsRptRecord('v=TLSRPTv1; rua=mailto:a@b.example')).toBe(true);
    expect(isTlsRptRecord('v=STSv1; id=1')).toBe(false);
  });
});

describe('takeover fingerprints', () => {
  const list = getDefaultTakeoverFingerprints();

  it('loads services and matches suffixes and region patterns', () => {
    expect(list.services.length).toBeGreaterThanOrEqual(8);
    expect(matchTakeoverService(['old-site.github.io'], list)?.id).toBe('github-pages');
    expect(matchTakeoverService(['bucket-one.s3-website.eu-west-1.amazonaws.com'], list)?.id).toBe('aws-s3');
    expect(matchTakeoverService(['notgithub.io'], list)).toBeUndefined();
    expect(matchTakeoverService(['example.com'], list)).toBeUndefined();
  });

  it('matches unclaimed fingerprints case-insensitively', () => {
    const service = matchTakeoverService(['old-site.github.io'], list)!;
    expect(findUnclaimedFingerprint('<html>there ISN\'T a github pages site here.</html>', service)).toBe(
      "There isn't a GitHub Pages site here.",
    );
    expect(findUnclaimedFingerprint('<html>normal page</html>', service)).toBeUndefined();
  });
});

describe('M1 rule and scoring files', () => {
  it('loads versioned rules and scoring data', () => {
    const ruleSet = loadM1RuleSet();
    const scoring = loadM1ScoringConfig();
    expect(ruleSet.moduleId).toBe('M1');
    expect(ruleSet.ruleVersion).toBe('M1-2026.12.1');
    expect(ruleSet.rules.length).toBeGreaterThanOrEqual(40);
    expect(new Set(ruleSet.rules.map((rule) => rule.id)).size).toBe(ruleSet.rules.length);
    expect(scoring.version).toBe('score-2026.12.1');
    expect(scoring.startingScore).toBe(100);
    expect(ruleSet.rules.every((rule) => rule.references.length >= 1)).toBe(true);
    expect(ruleSet.rules.every((rule) => ['high', 'medium', 'low'].includes(rule.confidence))).toBe(true);
    expect(ruleSet.rules.find((rule) => rule.id === 'M1-SOURCE-UNAVAILABLE')?.weight).toBe(0);
    expect(scoring.frameworkNotes.ISO_27001).toContain('not certified');
  });
});
