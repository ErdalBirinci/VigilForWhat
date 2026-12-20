import { sha256Hex } from '@vigil/core';
import {
  findUnclaimedFingerprint,
  getDefaultTakeoverFingerprints,
  matchTakeoverService,
  type TakeoverFingerprintList,
} from '../fingerprints';
import { dnsResponse, normalizeHost } from './helpers';
import type { M1Run } from '../types';

export const DEFAULT_CANDIDATE_LABELS = ['www', 'mail', 'autodiscover', 'autoconfig', 'webmail', 'smtp', 'vpn'];
const MAX_CNAME_DEPTH = 8;
const MAX_STORED_BODY_BYTES = 262_144;

interface CnameResolution {
  chain: string[];
  allQueriesOk: boolean;
  lastError?: string;
  evidenceId: string;
}

async function resolveCnameChain(run: M1Run, candidate: string): Promise<CnameResolution> {
  const queries: Array<Record<string, unknown>> = [];
  const chain: string[] = [];
  const visited = new Set<string>();
  let current = candidate;
  let allQueriesOk = true;
  let lastError: string | undefined;

  for (let depth = 0; depth < MAX_CNAME_DEPTH; depth += 1) {
    if (visited.has(current)) break;
    visited.add(current);
    const result = await run.context.providers.dns.resolveCname(current);
    if (!result.ok) {
      queries.push({ name: current, available: false, code: result.code, message: result.message });
      allQueriesOk = false;
      lastError = result.message;
      break;
    }
    const next = result.data.map(normalizeHost).filter(Boolean);
    queries.push({ name: current, available: true, records: next });
    if (next.length === 0) break;
    for (const target of next) {
      if (!chain.includes(target)) chain.push(target);
    }
    current = next[next.length - 1]!;
    if (chain.length > MAX_CNAME_DEPTH * 2) break;
  }

  const evidenceId = await run.recordJson(
    'dns:cname-chain',
    { candidate, type: 'CNAME', maxDepth: MAX_CNAME_DEPTH },
    { available: allQueriesOk, queries, chain },
  );
  return { chain, allQueriesOk, lastError, evidenceId };
}

async function checkCandidate(run: M1Run, candidate: string, fingerprints: TakeoverFingerprintList): Promise<void> {
  const now = run.context.now();
  const cname = await resolveCnameChain(run, candidate);

  if (!cname.allQueriesOk) {
    run.addLimitation(
      `CNAME chain (${candidate})`,
      `CNAME lookup failed: ${cname.lastError ?? 'source unavailable'}`,
      cname.evidenceId,
    );
  }
  if (cname.chain.length === 0) return;

  const finalTarget = cname.chain[cname.chain.length - 1]!;
  const [aResult, aaaaResult] = await Promise.all([
    run.context.providers.dns.resolve4(finalTarget),
    run.context.providers.dns.resolve6(finalTarget),
  ]);
  const addressEvidenceId = await run.recordJson(
    'dns:cname-address',
    { name: finalTarget, types: ['A', 'AAAA'], candidate },
    { a: dnsResponse(aResult), aaaa: dnsResponse(aaaaResult) },
  );
  const addresses = [...(aResult.ok ? aResult.data : []), ...(aaaaResult.ok ? aaaaResult.data : [])];
  const addressKnown = aResult.ok && aaaaResult.ok;
  if (!addressKnown) {
    run.addLimitation(
      `CNAME target address (${candidate} -> ${finalTarget})`,
      'A or AAAA lookup failed; the audit cannot tell whether this CNAME target resolves.',
      addressEvidenceId,
    );
  }
  const dangling = addressKnown && addresses.length === 0;
  const service = matchTakeoverService(cname.chain, fingerprints);
  const baseEvidenceIds = [cname.evidenceId, addressEvidenceId];

  if (service) {
    const url = `https://${candidate}/`;
    const httpResult = await run.context.providers.http.get(url);
    const matchedFingerprint = httpResult.ok
      ? findUnclaimedFingerprint(Buffer.from(httpResult.data.body).toString('utf8'), service)
      : undefined;
    const httpEvidenceId = await run.recordEvidence(
      'http:takeover-check',
      { method: 'GET', url, candidate, service: service.id },
      httpResult.ok
        ? {
            available: true,
            status: httpResult.data.status,
            finalUrl: httpResult.data.url,
            redirectChain: httpResult.data.redirectChain,
            headers: httpResult.data.headers,
            bodySha256: sha256Hex(httpResult.data.body),
            bodyLength: httpResult.data.body.byteLength,
            truncated: httpResult.data.truncated,
            service: { id: service.id, name: service.name },
            matchedFingerprint: matchedFingerprint ?? null,
            dangling,
          }
        : {
            available: false,
            code: httpResult.code,
            message: httpResult.message,
            service: { id: service.id, name: service.name },
            dangling,
          },
      httpResult.ok
        ? [
            {
              name: 'candidate-response.body',
              mediaType: httpResult.data.headers['content-type'] ?? 'text/html',
              content: httpResult.data.body.subarray(0, MAX_STORED_BODY_BYTES),
            },
            {
              name: 'candidate-response.headers.json',
              mediaType: 'application/json',
              content: JSON.stringify(httpResult.data.headers, null, 2),
            },
          ]
        : undefined,
    );

    if (!httpResult.ok) {
      run.addLimitation(
        `Takeover check (${candidate})`,
        `HTTPS GET failed: ${httpResult.message}`,
        httpEvidenceId,
      );
    }

    if (matchedFingerprint) {
      run.addFinding({
        ruleId: 'M1-SUBDOMAIN-TAKEOVER',
        source: 'dns:cname-chain+http:takeover-check',
        evidenceIds: [...baseEvidenceIds, httpEvidenceId],
        message: `We observed ${candidate} with a CNAME chain to ${service.name} (${cname.chain.join(' -> ')}) at ${now}. An HTTPS GET to ${url} returned HTTP ${httpResult.ok ? httpResult.data.status : 'no response'} and the body contained the unclaimed-resource fingerprint "${matchedFingerprint}". This is a potential subdomain takeover, not a confirmed one. Human verification is required. Do not register or claim the resource.`,
        details: {
          candidate,
          cnameChain: cname.chain,
          service: { id: service.id, name: service.name },
          matchedFingerprint,
          url,
          httpStatus: httpResult.ok ? httpResult.data.status : undefined,
          finalUrl: httpResult.ok ? httpResult.data.url : undefined,
          addresses,
          dangling,
        },
      });
      return;
    }

    if (dangling && cname.allQueriesOk) {
      run.addFinding({
        ruleId: 'M1-DANGLING-CNAME',
        source: 'dns:cname-chain+dns:cname-address',
        evidenceIds: baseEvidenceIds,
        message: `We observed ${candidate} with a CNAME chain (${cname.chain.join(' -> ')}) at ${now}. The final target ${finalTarget} returned no A or AAAA records. ${httpResult.ok ? 'The HTTPS GET to the candidate did not show a known unclaimed-resource fingerprint.' : 'The HTTPS GET to the candidate could not be completed.'}`,
        details: {
          candidate,
          cnameChain: cname.chain,
          finalTarget,
          service: { id: service.id, name: service.name },
          addresses,
          httpStatus: httpResult.ok ? httpResult.data.status : undefined,
        },
      });
    }
    return;
  }

  if (dangling && cname.allQueriesOk) {
    run.addFinding({
      ruleId: 'M1-DANGLING-CNAME',
      source: 'dns:cname-chain+dns:cname-address',
      evidenceIds: baseEvidenceIds,
      message: `We observed ${candidate} with a CNAME chain (${cname.chain.join(' -> ')}) at ${now}. The final target ${finalTarget} returned no A or AAAA records.`,
      details: { candidate, cnameChain: cname.chain, finalTarget, addresses },
    });
  }
}

export async function checkSubdomainTakeover(
  run: M1Run,
  fingerprintList: TakeoverFingerprintList = getDefaultTakeoverFingerprints(),
): Promise<void> {
  const labels = run.context.options?.candidateLabels ?? DEFAULT_CANDIDATE_LABELS;
  const candidates = [...new Set([run.domain, ...labels.map((label) => `${label}.${run.domain}`)])];
  for (const candidate of candidates) {
    await checkCandidate(run, candidate, fingerprintList);
  }
}
