import { sha256Hex } from '@vigil/core';
import {
  countDirectLookupTerms,
  getDirectAll,
  isSpfRecord,
  parseSpf,
  type ParsedSpf,
  type SpfQualifier,
} from '../parsers/spf';
import { isDmarcRecord, parseDmarc } from '../parsers/dmarc';
import { parseMtaStsPolicy } from '../parsers/mta-sts';
import {
  isTlsRptRecord,
  looksLikeDkimRecord,
  parseBimi,
  parseDkimRecord,
  parseTlsRpt,
} from '../parsers/records';
import type { M1Run, SourceResult } from '../types';

export const DEFAULT_DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 'mail', 's1', 's2'];

function flatTxt(records: string[][]): string[] {
  return records.map((chunks) => chunks.join(''));
}

function dnsResponse<T>(result: SourceResult<T>): Record<string, unknown> {
  if (result.ok) return { available: true, data: result.data };
  return { available: false, code: result.code, message: result.message };
}

interface SpfEvaluation {
  lookups: number;
  voidLookups: number;
  allQualifier?: SpfQualifier;
  evidenceIds: string[];
  unresolvedTargets: string[];
  expansionErrors: string[];
  evidenceEntryId: string;
}

async function evaluateSpfChain(run: M1Run, domain: string, rootParsed: ParsedSpf): Promise<SpfEvaluation> {
  const evidenceIds: string[] = [];
  const unresolvedTargets: string[] = [];
  const expansionErrors: string[] = [];
  let fetchedTargets = 0;
  const MAX_TARGET_FETCHES = 30;

  const visit = async (
    currentDomain: string,
    parsed: ParsedSpf,
    depth: number,
    ancestors: Set<string>,
  ): Promise<{ lookups: number; voidLookups: number; all?: SpfQualifier }> => {
    let lookups = countDirectLookupTerms(parsed);
    let voidLookups = 0;
    let effectiveAll: SpfQualifier | undefined = getDirectAll(parsed)?.qualifier;

    const targets: Array<{ target: string; via: 'include' | 'redirect' }> = [];
    for (const term of parsed.terms) {
      if (term.name === 'include' && term.value) targets.push({ target: term.value, via: 'include' });
    }
    if (parsed.redirect) targets.push({ target: parsed.redirect, via: 'redirect' });

    for (const { target, via } of targets) {
      if (depth >= 10 || ancestors.has(target)) {
        expansionErrors.push(`SPF ${via} loop or nesting deeper than 10 at ${target}`);
        continue;
      }
      if (fetchedTargets >= MAX_TARGET_FETCHES) {
        expansionErrors.push(`SPF include expansion stopped after ${MAX_TARGET_FETCHES} DNS lookups`);
        break;
      }
      fetchedTargets += 1;
      const result = await run.context.providers.dns.resolveTxt(target);
      const evidenceId = await run.recordJson(
        'dns:spf-include',
        { type: 'TXT', name: target, via, from: currentDomain },
        dnsResponse(result),
      );
      evidenceIds.push(evidenceId);
      if (!result.ok) {
        unresolvedTargets.push(target);
        continue;
      }
      const records = flatTxt(result.data).filter(isSpfRecord);
      if (records.length === 0) {
        voidLookups += 1;
        continue;
      }
      const nestedParsed = parseSpf(records[0]!);
      const nested = await visit(target, nestedParsed, depth + 1, new Set([...ancestors, target]));
      lookups += nested.lookups;
      voidLookups += nested.voidLookups;
      if (via === 'redirect' && getDirectAll(parsed) === undefined && effectiveAll === undefined) {
        effectiveAll = nested.all;
      }
    }
    return { lookups, voidLookups, all: effectiveAll };
  };

  const result = await visit(domain, rootParsed, 0, new Set([domain.toLowerCase()]));
  const evidenceEntryId = await run.recordJson(
    'dns:spf-evaluation',
    { domain, namesFetched: evidenceIds.length },
    {
      lookups: result.lookups,
      voidLookups: result.voidLookups,
      effectiveAll: result.all,
      unresolvedTargets,
      expansionErrors,
    },
  );
  return {
    lookups: result.lookups,
    voidLookups: result.voidLookups,
    allQualifier: result.all,
    evidenceIds,
    unresolvedTargets,
    expansionErrors,
    evidenceEntryId,
  };
}

export async function checkSpf(run: M1Run): Promise<void> {
  const source = 'dns:spf';
  const result = await run.context.providers.dns.resolveTxt(run.domain);
  const evidenceId = await run.recordJson(source, { type: 'TXT', name: run.domain }, dnsResponse(result));
  if (!result.ok) {
    run.addLimitation('SPF', `TXT lookup failed: ${result.message}`, evidenceId);
    return;
  }

  const spfRecords = flatTxt(result.data)
    .map((record) => record.trim())
    .filter(isSpfRecord);
  const now = run.context.now();

  if (spfRecords.length === 0) {
    run.addFinding({
      ruleId: 'M1-SPF-MISSING',
      source,
      evidenceIds: [evidenceId],
      message: `We observed no SPF TXT record at ${run.domain} at ${now} from a public DNS TXT query.`,
      details: { query: run.domain, spfRecordCount: 0 },
    });
    return;
  }

  if (spfRecords.length > 1) {
    run.addFinding({
      ruleId: 'M1-SPF-MULTIPLE',
      source,
      evidenceIds: [evidenceId],
      message: `We observed ${spfRecords.length} SPF TXT records at ${run.domain} at ${now} from a public DNS TXT query.`,
      details: { spfRecordCount: spfRecords.length, records: spfRecords },
    });
    return;
  }

  const raw = spfRecords[0]!;
  const parsed = parseSpf(raw);
  const evaluation = await evaluateSpfChain(run, run.domain, parsed);
  const syntaxErrors = [...parsed.errors, ...evaluation.expansionErrors];
  const evidenceIds = [evidenceId, evaluation.evidenceEntryId];

  if (evaluation.unresolvedTargets.length > 0) {
    run.addLimitation(
      'SPF include expansion',
      `TXT lookup failed for ${evaluation.unresolvedTargets.length} include or redirect target(s): ${evaluation.unresolvedTargets.join(', ')}`,
      evaluation.evidenceIds[evaluation.evidenceIds.length - 1],
    );
  }

  if (syntaxErrors.length > 0) {
    run.addFinding({
      ruleId: 'M1-SPF-SYNTAX',
      source,
      evidenceIds,
      message: `We observed syntax errors in the SPF record at ${run.domain} at ${now} from a public DNS TXT query.`,
      details: { errors: syntaxErrors, record: raw },
    });
  }

  if (evaluation.lookups > 10) {
    run.addFinding({
      ruleId: 'M1-SPF-TOO-MANY-LOOKUPS',
      source,
      evidenceIds,
      message: `We counted ${evaluation.lookups} DNS-lookup terms in the SPF record at ${run.domain} at ${now} (including nested includes and redirects). The RFC 7208 limit is 10.`,
      details: {
        lookups: evaluation.lookups,
        limit: 10,
        voidLookups: evaluation.voidLookups,
        unresolvedTargets: evaluation.unresolvedTargets,
      },
    });
  }

  const qualifier: SpfQualifier = evaluation.allQualifier ?? '?';
  const details = {
    record: raw,
    effectiveAll: qualifier,
    lookups: evaluation.lookups,
    voidLookups: evaluation.voidLookups,
    explicitAll: evaluation.allQualifier !== undefined,
    parsed: { mechanisms: parsed.terms, modifiers: parsed.modifiers, redirect: parsed.redirect, errors: parsed.errors },
  };

  const ruleByQualifier: Partial<Record<SpfQualifier, string>> = {
    '+': 'M1-SPF-ALL-PASS',
    '?': 'M1-SPF-ALL-NEUTRAL',
    '~': 'M1-SPF-ALL-SOFTFAIL',
  };
  const ruleId = ruleByQualifier[qualifier];
  if (ruleId) {
    const explanation =
      evaluation.allQualifier === undefined
        ? 'No all mechanism or redirect was present, so the effective result is neutral (?all).'
        : `The effective all mechanism is ${evaluation.allQualifier}all.`;
    run.addFinding({
      ruleId,
      source,
      evidenceIds,
      message: `We observed the SPF record at ${run.domain} with effective qualifier ${qualifier}all at ${now} from a public DNS TXT query. ${explanation}`,
      details,
    });
  }
}

export async function checkDkim(run: M1Run): Promise<void> {
  const source = 'dns:dkim';
  const selectors = run.context.options?.dkimSelectors ?? DEFAULT_DKIM_SELECTORS;
  const probeEvidenceIds: string[] = [];
  const revokedSelectors: string[] = [];
  const invalid: Array<{ selector: string; errors: string[] }> = [];
  const unavailableSelectors: string[] = [];
  let validSelector: string | undefined;
  let validKeyType: string | undefined;

  for (const selector of selectors) {
    const name = `${selector}._domainkey.${run.domain}`;
    const result = await run.context.providers.dns.resolveTxt(name);
    const evidenceId = await run.recordJson(
      source,
      { type: 'TXT', name, selector },
      dnsResponse(result),
    );
    probeEvidenceIds.push(evidenceId);
    if (!result.ok) {
      unavailableSelectors.push(selector);
      continue;
    }
    const candidates = flatTxt(result.data).filter(looksLikeDkimRecord);
    if (candidates.length === 0) continue;
    const parsed = parseDkimRecord(candidates[0]!);
    if (parsed.valid) {
      validSelector = validSelector ?? selector;
      validKeyType = validKeyType ?? parsed.keyType;
    } else if (parsed.revoked && parsed.errors.length === 0) {
      revokedSelectors.push(selector);
    } else {
      invalid.push({ selector, errors: parsed.errors });
    }
  }

  if (unavailableSelectors.length > 0) {
    run.addLimitation(
      'DKIM selector probes',
      `TXT lookup failed for ${unavailableSelectors.length} of ${selectors.length} common selectors: ${unavailableSelectors.join(', ')}`,
      probeEvidenceIds[probeEvidenceIds.length - 1],
    );
  }

  if (validSelector) return;

  const now = run.context.now();
  if (revokedSelectors.length > 0) {
    run.addFinding({
      ruleId: 'M1-DKIM-REVOKED',
      source,
      evidenceIds: probeEvidenceIds,
      message: `We observed a DKIM TXT record with an empty p= public key among the common selectors at ${run.domain} at ${now} (selector${revokedSelectors.length > 1 ? 's' : ''}: ${revokedSelectors.join(', ')}).`,
      details: { selectorsProbed: selectors, revokedSelectors },
    });
    return;
  }
  if (invalid.length > 0) {
    run.addFinding({
      ruleId: 'M1-DKIM-INVALID',
      source,
      evidenceIds: probeEvidenceIds,
      message: `We observed a DKIM TXT record with invalid content among the common selectors at ${run.domain} at ${now}.`,
      details: { selectorsProbed: selectors, invalid },
    });
    return;
  }
  if (unavailableSelectors.length === 0) {
    run.addFinding({
      ruleId: 'M1-DKIM-NOT-FOUND-COMMON',
      source,
      evidenceIds: probeEvidenceIds,
      message: `We did not find a DKIM public key among the common selectors (${selectors.join(', ')}) at ${run.domain} at ${now} from public DNS TXT lookups. This is not proof that DKIM is absent: other selectors may exist.`,
      details: { selectorsProbed: selectors, selectorsFound: [] },
    });
  }
}

export async function checkDmarc(run: M1Run): Promise<void> {
  const source = 'dns:dmarc';
  const name = `_dmarc.${run.domain}`;
  const result = await run.context.providers.dns.resolveTxt(name);
  const evidenceId = await run.recordJson(source, { type: 'TXT', name }, dnsResponse(result));
  if (!result.ok) {
    run.addLimitation('DMARC', `TXT lookup failed: ${result.message}`, evidenceId);
    return;
  }
  const records = flatTxt(result.data)
    .map((record) => record.trim())
    .filter(isDmarcRecord);
  const now = run.context.now();

  if (records.length === 0) {
    run.addFinding({
      ruleId: 'M1-DMARC-MISSING',
      source,
      evidenceIds: [evidenceId],
      message: `We observed no DMARC TXT record at ${name} at ${now} from a public DNS TXT query.`,
      details: { query: name, dmarcRecordCount: 0 },
    });
    return;
  }
  if (records.length > 1) {
    run.addFinding({
      ruleId: 'M1-DMARC-MULTIPLE',
      source,
      evidenceIds: [evidenceId],
      message: `We observed ${records.length} DMARC TXT records at ${name} at ${now} from a public DNS TXT query.`,
      details: { dmarcRecordCount: records.length, records },
    });
    return;
  }

  const parsed = parseDmarc(records[0]!);
  if (!parsed.valid) {
    run.addFinding({
      ruleId: 'M1-DMARC-INVALID',
      source,
      evidenceIds: [evidenceId],
      message: `We observed an invalid DMARC record at ${name} at ${now}: ${parsed.errors.join('; ')}.`,
      details: { errors: parsed.errors, tags: parsed.tags, record: parsed.raw },
    });
    return;
  }

  const summary = {
    record: parsed.raw,
    policy: parsed.policy,
    subdomainPolicy: parsed.subdomainPolicy,
    pct: parsed.pct,
    rua: parsed.rua,
    ruf: parsed.ruf,
    adkim: parsed.adkim ?? 'r',
    aspf: parsed.aspf ?? 'r',
  };

  if (parsed.policy === 'none') {
    run.addFinding({
      ruleId: 'M1-DMARC-POLICY-NONE',
      source,
      evidenceIds: [evidenceId],
      message: `We observed p=none in the DMARC record at ${name} at ${now} from a public DNS TXT query. The record asks receivers to take no action on failing mail.`,
      details: summary,
    });
  } else if (parsed.policy === 'quarantine') {
    run.addFinding({
      ruleId: 'M1-DMARC-POLICY-QUARANTINE',
      source,
      evidenceIds: [evidenceId],
      message: `We observed p=quarantine in the DMARC record at ${name} at ${now} from a public DNS TXT query.`,
      details: summary,
    });
  }

  if (parsed.policy !== 'none' && parsed.pct < 100) {
    run.addFinding({
      ruleId: 'M1-DMARC-PCT-PARTIAL',
      source,
      evidenceIds: [evidenceId],
      message: `We observed pct=${parsed.pct} in the DMARC record at ${name} at ${now}, so the policy applies to less than 100 percent of failing mail.`,
      details: summary,
    });
  }

  if (parsed.rua.length === 0) {
    run.addFinding({
      ruleId: 'M1-DMARC-NO-RUA',
      source,
      evidenceIds: [evidenceId],
      message: `We observed no rua tag in the DMARC record at ${name} at ${now} from a public DNS TXT query.`,
      details: summary,
    });
  }

  if (parsed.subdomainPolicy === 'none') {
    run.addFinding({
      ruleId: 'M1-DMARC-SP-NONE',
      source,
      evidenceIds: [evidenceId],
      message: `We observed sp=none in the DMARC record at ${name} at ${now}, so subdomains are not protected by the parent policy.`,
      details: summary,
    });
  }
}

export async function checkMtaSts(run: M1Run): Promise<void> {
  const now = run.context.now();
  const dnsName = `_mta-sts.${run.domain}`;
  const dnsResult = await run.context.providers.dns.resolveTxt(dnsName);
  const dnsEvidenceId = await run.recordJson(
    'dns:mta-sts',
    { type: 'TXT', name: dnsName },
    dnsResult.ok ? { available: true, flat: flatTxt(dnsResult.data) } : { available: false, code: dnsResult.code, message: dnsResult.message },
  );

  type DnsState =
    | { state: 'present'; id: string }
    | { state: 'absent' }
    | { state: 'invalid'; errors: string[] }
    | { state: 'unavailable' };
  let dnsState: DnsState;
  if (!dnsResult.ok) {
    dnsState = { state: 'unavailable' };
    run.addLimitation('MTA-STS DNS record', `TXT lookup failed: ${dnsResult.message}`, dnsEvidenceId);
  } else {
    const records = flatTxt(dnsResult.data)
      .map((value) => value.trim())
      .filter((value) => /^v=STSv1\s*(?:;|$)/i.test(value));
    if (records.length === 0) {
      dnsState = { state: 'absent' };
    } else {
      const tags: Record<string, string> = {};
      const errors: string[] = [];
      for (const part of records[0]!.split(';').map((item) => item.trim()).filter(Boolean)) {
        const equals = part.indexOf('=');
        if (equals <= 0) {
          errors.push(`Invalid tag "${part}"`);
          continue;
        }
        tags[part.slice(0, equals).trim().toLowerCase()] = part.slice(equals + 1).trim();
      }
      if (records.length > 1) errors.push('More than one _mta-sts TXT record was found');
      if (tags.v !== 'STSv1') errors.push('v must be STSv1');
      if (!tags.id || !/^[A-Za-z0-9]{1,32}$/.test(tags.id)) errors.push('id must be 1 to 32 alphanumeric characters');
      dnsState = errors.length > 0 ? { state: 'invalid', errors } : { state: 'present', id: tags.id! };
    }
  }

  const policyUrl = `https://mta-sts.${run.domain}/.well-known/mta-sts.txt`;
  const httpResult = await run.context.providers.http.get(policyUrl);
  const mtaStsSummary = httpResult.ok
    ? {
        available: true,
        status: httpResult.data.status,
        finalUrl: httpResult.data.url,
        redirectChain: httpResult.data.redirectChain,
        headers: httpResult.data.headers,
        bodySha256: sha256Hex(httpResult.data.body),
        bodyLength: httpResult.data.body.byteLength,
        truncated: httpResult.data.truncated,
      }
    : { available: false, code: httpResult.code, message: httpResult.message };
  const mtaStsArtifacts = [
    { name: 'observation.json', mediaType: 'application/json', content: JSON.stringify(mtaStsSummary, null, 2) },
    ...(httpResult.ok
      ? [
          {
            name: 'mta-sts-policy.txt',
            mediaType: httpResult.data.headers['content-type'] ?? 'text/plain',
            content: httpResult.data.body,
          },
        ]
      : []),
  ];
  const httpEvidenceId = await run.recordEvidence(
    'http:mta-sts',
    { method: 'GET', url: policyUrl },
    mtaStsSummary,
    mtaStsArtifacts,
  );

  type HttpState =
    | { state: 'valid'; mode: 'enforce' | 'testing' | 'none'; mx: string[]; maxAge: number }
    | { state: 'absent'; status: number }
    | { state: 'invalid'; errors: string[] }
    | { state: 'unavailable' };
  let httpState: HttpState;
  if (!httpResult.ok) {
    httpState = { state: 'unavailable' };
    run.addLimitation('MTA-STS policy fetch', `HTTPS policy could not be fetched: ${httpResult.message}`, httpEvidenceId);
  } else if (httpResult.data.status === 404 || httpResult.data.status === 410) {
    httpState = { state: 'absent', status: httpResult.data.status };
  } else if (httpResult.data.status >= 200 && httpResult.data.status < 300) {
    const parsed = parseMtaStsPolicy(Buffer.from(httpResult.data.body).toString('utf8'));
    httpState = parsed.valid
      ? { state: 'valid', mode: parsed.mode!, mx: parsed.mx, maxAge: parsed.maxAge! }
      : { state: 'invalid', errors: parsed.errors };
  } else {
    httpState = { state: 'unavailable' };
    run.addLimitation(
      'MTA-STS policy fetch',
      `HTTPS policy returned HTTP ${httpResult.data.status}; the policy could not be checked.`,
      httpEvidenceId,
    );
  }

  const evidenceIds = [dnsEvidenceId, httpEvidenceId];
  const dnsLabel = dnsState.state === 'present' ? `present (id=${dnsState.id})` : dnsState.state;
  const dnsDescription =
    dnsState.state === 'present'
      ? `a valid _mta-sts TXT record (id=${dnsState.id})`
      : dnsState.state === 'absent'
        ? 'no _mta-sts TXT record'
        : dnsState.state === 'invalid'
          ? `an invalid _mta-sts TXT record (${dnsState.errors.join('; ')})`
          : 'an unchecked _mta-sts TXT record (source unavailable)';

  if (httpState.state === 'valid') {
    if (dnsState.state === 'absent' || dnsState.state === 'invalid') {
      run.addFinding({
        ruleId: 'M1-MTA-STS-INVALID',
        source: 'http:mta-sts+dns:mta-sts',
        evidenceIds,
        message: `We observed a valid MTA-STS policy at ${policyUrl} at ${now}, but ${dnsDescription} at ${dnsName}. MTA-STS needs both parts.`,
        details: { policyUrl, dnsState, httpState, dnsLabel },
      });
      return;
    }
    if (httpState.mode === 'testing') {
      run.addFinding({
        ruleId: 'M1-MTA-STS-TESTING',
        source: 'http:mta-sts',
        evidenceIds,
        message: `We observed mode=testing in the MTA-STS policy at ${policyUrl} at ${now} from an HTTPS GET.`,
        details: { policyUrl, mode: httpState.mode, mx: httpState.mx, maxAge: httpState.maxAge, dnsState },
      });
    } else if (httpState.mode === 'none') {
      run.addFinding({
        ruleId: 'M1-MTA-STS-MODE-NONE',
        source: 'http:mta-sts',
        evidenceIds,
        message: `We observed mode=none in the MTA-STS policy at ${policyUrl} at ${now} from an HTTPS GET.`,
        details: { policyUrl, mode: httpState.mode, mx: httpState.mx, maxAge: httpState.maxAge, dnsState },
      });
    }
    return;
  }

  if (httpState.state === 'invalid') {
    run.addFinding({
      ruleId: 'M1-MTA-STS-INVALID',
      source: 'http:mta-sts',
      evidenceIds,
      message: `We observed an invalid MTA-STS policy at ${policyUrl} at ${now}: ${httpState.errors.join('; ')}.`,
      details: { policyUrl, errors: httpState.errors, dnsState },
    });
    return;
  }

  if (httpState.state === 'absent') {
    if (dnsState.state === 'present' || dnsState.state === 'invalid') {
      run.addFinding({
        ruleId: 'M1-MTA-STS-INVALID',
        source: 'http:mta-sts+dns:mta-sts',
        evidenceIds,
        message: `We observed ${dnsDescription} at ${dnsName}, but the HTTPS policy at ${policyUrl} returned HTTP ${httpState.status} at ${now}. MTA-STS needs both parts.`,
        details: { policyUrl, status: httpState.status, dnsState },
      });
    } else {
      run.addFinding({
        ruleId: 'M1-MTA-STS-MISSING',
        source: 'http:mta-sts',
        evidenceIds,
        message: `We observed no MTA-STS policy at ${policyUrl} (HTTP ${httpState.status}) and ${dnsDescription} at ${dnsName} at ${now}.`,
        details: { policyUrl, status: httpState.status, dnsState },
      });
    }
    return;
  }

  // HTTP policy unavailable. Only a known-invalid DNS part can produce a finding here.
  if (dnsState.state === 'invalid') {
    run.addFinding({
      ruleId: 'M1-MTA-STS-INVALID',
      source: 'dns:mta-sts',
      evidenceIds,
      message: `We observed an invalid _mta-sts TXT record at ${dnsName} at ${now}: ${dnsState.errors.join('; ')}.`,
      details: { dnsName, errors: dnsState.errors, dnsState, httpState },
    });
  }
}

export async function checkTlsRpt(run: M1Run): Promise<void> {
  const source = 'dns:tls-rpt';
  const name = `_smtp._tls.${run.domain}`;
  const result = await run.context.providers.dns.resolveTxt(name);
  const evidenceId = await run.recordJson(source, { type: 'TXT', name }, dnsResponse(result));
  if (!result.ok) {
    run.addLimitation('TLS-RPT', `TXT lookup failed: ${result.message}`, evidenceId);
    return;
  }
  const records = flatTxt(result.data)
    .map((record) => record.trim())
    .filter(isTlsRptRecord);
  const now = run.context.now();
  if (records.length === 0) {
    run.addFinding({
      ruleId: 'M1-TLS-RPT-MISSING',
      source,
      evidenceIds: [evidenceId],
      message: `We observed no TLS-RPT TXT record at ${name} at ${now} from a public DNS TXT query.`,
      details: { query: name },
    });
    return;
  }
  const parsed = parseTlsRpt(records[0]!);
  if (!parsed.valid) {
    run.addFinding({
      ruleId: 'M1-TLS-RPT-INVALID',
      source,
      evidenceIds: [evidenceId],
      message: `We observed an invalid TLS-RPT record at ${name} at ${now}: ${parsed.errors.join('; ')}.`,
      details: { errors: parsed.errors, record: parsed.raw, rua: parsed.rua },
    });
  }
}

export async function checkBimi(run: M1Run): Promise<void> {
  const source = 'dns:bimi';
  const name = `default._bimi.${run.domain}`;
  const result = await run.context.providers.dns.resolveTxt(name);
  const evidenceId = await run.recordJson(
    source,
    { type: 'TXT', name },
    result.ok
      ? {
          available: true,
          records: result.data,
          parsed: flatTxt(result.data)
            .filter((record) => /^v=BIMI1\s*(?:;|$)/i.test(record.trim()))
            .map((record) => parseBimi(record)),
        }
      : { available: false, code: result.code, message: result.message },
  );
  if (!result.ok) run.addLimitation('BIMI (informational)', `TXT lookup failed: ${result.message}`, evidenceId);
}

export async function checkDnssec(run: M1Run): Promise<void> {
  const source = 'dnssec:validator';
  const result = await run.context.providers.dnssec.check(run.domain);
  const evidenceId = await run.recordJson(
    source,
    { name: run.domain, types: ['DS', 'DNSKEY'], method: 'authenticated DNS lookup' },
    result.ok
      ? { available: true, ...result.data }
      : { available: false, code: result.code, message: result.message },
  );
  if (!result.ok) {
    run.addLimitation('DNSSEC validation', `DNSSEC records could not be checked: ${result.message}`, evidenceId);
    return;
  }
  const { ds, dnskey, dsAuthenticated, dnskeyAuthenticated } = result.data;
  const now = run.context.now();
  const details = {
    dsCount: ds.length,
    dnskeyCount: dnskey.length,
    dsAuthenticated,
    dnskeyAuthenticated,
    resolverReportedBogus: result.data.bogus === true,
    ds,
    dnskey,
  };

  if (result.data.bogus) {
    run.addFinding({
      ruleId: 'M1-DNSSEC-INVALID',
      source,
      evidenceIds: [evidenceId],
      message: `We queried DNSSEC records for ${run.domain} through a validating resolver at ${now}, and it returned DNS status SERVFAIL (2). This can indicate a broken DNSSEC chain of trust. Human verification with a DNSSEC tool is required.`,
      details,
    });
    return;
  }

  if (ds.length === 0 && dnskey.length === 0) {
    run.addFinding({
      ruleId: 'M1-DNSSEC-MISSING',
      source,
      evidenceIds: [evidenceId],
      message: `We observed no DS or DNSKEY records for ${run.domain} at ${now} from an authenticated DNS lookup.`,
      details,
    });
    return;
  }
  if (ds.length > 0 && dnskey.length === 0) {
    run.addFinding({
      ruleId: 'M1-DNSSEC-INVALID',
      source,
      evidenceIds: [evidenceId],
      message: `We observed ${ds.length} DS record(s) for ${run.domain} at ${now}, but no DNSKEY records. The DNSSEC chain of trust could not be completed.`,
      details,
    });
    return;
  }
  if (ds.length === 0 && dnskey.length > 0) {
    run.addFinding({
      ruleId: 'M1-DNSSEC-UNSIGNED-DELEGATION',
      source,
      evidenceIds: [evidenceId],
      message: `We observed ${dnskey.length} DNSKEY record(s) for ${run.domain} at ${now}, but no DS record. The zone is not linked to the parent trust anchor.`,
      details,
    });
    return;
  }
  if (!dsAuthenticated || !dnskeyAuthenticated) {
    run.addFinding({
      ruleId: 'M1-DNSSEC-INVALID',
      source,
      evidenceIds: [evidenceId],
      message: `We observed DS and DNSKEY records for ${run.domain} at ${now}, but the validating resolver did not mark ${!dsAuthenticated ? 'the DS response' : 'the DNSKEY response'} as authenticated. Human verification with a DNSSEC tool is required.`,
      details,
    });
  }
}

export async function checkCaa(run: M1Run): Promise<void> {
  const source = 'dns:caa';
  const result = await run.context.providers.dns.resolveCaa(run.domain);
  const evidenceId = await run.recordJson(source, { type: 'CAA', name: run.domain }, dnsResponse(result));
  if (!result.ok) {
    run.addLimitation('CAA', `CAA lookup failed: ${result.message}`, evidenceId);
    return;
  }
  if (result.data.length === 0) {
    run.addFinding({
      ruleId: 'M1-CAA-MISSING',
      source,
      evidenceIds: [evidenceId],
      message: `We observed no CAA records for ${run.domain} at ${run.context.now()} from a public DNS CAA query.`,
      details: { query: run.domain, caaRecordCount: 0 },
    });
  }
}
