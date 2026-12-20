import { dnsResponse, normalizeHost } from './helpers';
import type { M1Run } from '../types';

export async function checkNs(run: M1Run): Promise<void> {
  const source = 'dns:ns';
  const result = await run.context.providers.dns.resolveNs(run.domain);
  const evidenceId = await run.recordJson(source, { type: 'NS', name: run.domain }, dnsResponse(result));
  if (!result.ok) {
    run.addLimitation('Name servers', `NS lookup failed: ${result.message}`, evidenceId);
    return;
  }
  const servers = [...new Set(result.data.map(normalizeHost).filter(Boolean))].sort();
  const now = run.context.now();

  if (servers.length === 0) {
    run.addFinding({
      ruleId: 'M1-NS-MISSING',
      source,
      evidenceIds: [evidenceId],
      message: `We observed no NS records for ${run.domain} at ${now} from a public DNS NS query.`,
      details: { query: run.domain, nameServers: [] },
    });
    return;
  }

  if (servers.length < 2) {
    run.addFinding({
      ruleId: 'M1-NS-SINGLE',
      source,
      evidenceIds: [evidenceId],
      message: `We observed ${servers.length} name server for ${run.domain} at ${now} from a public DNS NS query (${servers.join(', ')}).`,
      details: { query: run.domain, nameServers: servers },
    });
  }

  for (const server of servers) {
    const [aResult, aaaaResult] = await Promise.all([
      run.context.providers.dns.resolve4(server),
      run.context.providers.dns.resolve6(server),
    ]);
    const addressEvidenceId = await run.recordJson(
      'dns:ns-address',
      { name: server, types: ['A', 'AAAA'], forNameServerOf: run.domain },
      { a: dnsResponse(aResult), aaaa: dnsResponse(aaaaResult) },
    );
    const addresses = [...(aResult.ok ? aResult.data : []), ...(aaaaResult.ok ? aaaaResult.data : [])];
    if (addresses.length > 0) continue;
    if (!aResult.ok || !aaaaResult.ok) {
      run.addLimitation(
        `Name server address (${server})`,
        'A or AAAA lookup failed; the audit cannot tell whether this name server is dangling.',
        addressEvidenceId,
      );
      continue;
    }
    run.addFinding({
      ruleId: 'M1-NS-DANGLING',
      source: 'dns:ns-address',
      evidenceIds: [evidenceId, addressEvidenceId],
      message: `We observed NS record ${server} for ${run.domain} at ${now}, but ${server} returned no A or AAAA records.`,
      details: { nameServer: server, nameServers: servers },
    });
  }
}

export async function checkWildcard(run: M1Run): Promise<void> {
  const source = 'dns:wildcard';
  const token = run.context
    .idGenerator()
    .replace(/[^a-z0-9]/gi, '')
    .slice(0, 12)
    .toLowerCase();
  const probeName = `vfw-wildcard-${token || 'probe'}.${run.domain}`;
  const [aResult, aaaaResult, cnameResult] = await Promise.all([
    run.context.providers.dns.resolve4(probeName),
    run.context.providers.dns.resolve6(probeName),
    run.context.providers.dns.resolveCname(probeName),
  ]);
  const response = {
    name: probeName,
    a: dnsResponse(aResult),
    aaaa: dnsResponse(aaaaResult),
    cname: dnsResponse(cnameResult),
  };
  const evidenceId = await run.recordJson(source, { name: probeName, types: ['A', 'AAAA', 'CNAME'] }, response);
  const anyRecords =
    (aResult.ok && aResult.data.length > 0) ||
    (aaaaResult.ok && aaaaResult.data.length > 0) ||
    (cnameResult.ok && cnameResult.data.length > 0);
  const anyFailed = !aResult.ok || !aaaaResult.ok || !cnameResult.ok;

  if (anyFailed) {
    run.addLimitation(
      'Wildcard DNS probe',
      `One or more A, AAAA or CNAME lookups failed for the random probe name ${probeName}.`,
      evidenceId,
    );
  }

  if (anyRecords) {
    run.addFinding({
      ruleId: 'M1-WILDCARD-DNS',
      source,
      evidenceIds: [evidenceId],
      message: `We observed that the random, non-existent name ${probeName} below ${run.domain} resolved at ${run.context.now()}. This indicates wildcard DNS for ${run.domain}.`,
      details: {
        probeName,
        a: aResult.ok ? aResult.data : [],
        aaaa: aaaaResult.ok ? aaaaResult.data : [],
        cname: cnameResult.ok ? cnameResult.data : [],
      },
    });
  }
}
