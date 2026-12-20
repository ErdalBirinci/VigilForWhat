import { dnsResponse, normalizeHost } from './helpers';
import type { M1Run, MxRecord } from '../types';

interface NormalizedMx extends MxRecord {
  isNull: boolean;
}

export async function checkMx(run: M1Run): Promise<void> {
  const source = 'dns:mx';
  const result = await run.context.providers.dns.resolveMx(run.domain);
  const mxEvidenceId = await run.recordJson(source, { type: 'MX', name: run.domain }, dnsResponse(result));
  if (!result.ok) {
    run.addLimitation('MX records', `MX lookup failed: ${result.message}`, mxEvidenceId);
    return;
  }

  const normalized: NormalizedMx[] = result.data.map((record) => {
    const raw = record.exchange.trim();
    const isNull = raw === '.' || raw === '';
    return { exchange: isNull ? '.' : normalizeHost(raw), priority: record.priority, isNull };
  });
  normalized.sort((a, b) => a.priority - b.priority || a.exchange.localeCompare(b.exchange));
  const deduped: NormalizedMx[] = [];
  const seen = new Set<string>();
  for (const record of normalized) {
    const key = `${record.exchange}|${record.isNull ? 'null' : 'mx'}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(record);
  }
  const now = run.context.now();

  if (deduped.length === 0) {
    run.addFinding({
      ruleId: 'M1-MX-MISSING',
      source,
      evidenceIds: [mxEvidenceId],
      message: `We observed no MX records for ${run.domain} at ${now} from a public DNS MX query. If the domain is not used for email, this may be intended.`,
      details: { query: run.domain, mxRecords: [] },
    });
    return;
  }

  const nullRecords = deduped.filter((record) => record.isNull);
  if (nullRecords.length > 0) {
    // RFC 7505 null MX: a single "." MX means the domain accepts no mail.
    if (deduped.length === 1) return;
    run.addLimitation(
      'MX records',
      'The domain publishes a null MX record together with other MX records. The null MX was ignored and the remaining records were checked.',
      mxEvidenceId,
    );
  }

  const hosts = deduped.filter((record) => !record.isNull);
  if (hosts.length === 0) return;

  const smtpEnabled = run.context.options?.enableSmtpProbe ?? true;
  let reportedSmtpDisabled = false;

  for (const mx of hosts) {
    const host = mx.exchange;
    const cnameResult = await run.context.providers.dns.resolveCname(host);
    const cnameEvidenceId = await run.recordJson(
      'dns:mx-cname',
      { type: 'CNAME', name: host, forMxOf: run.domain },
      dnsResponse(cnameResult),
    );
    const baseEvidenceIds = [mxEvidenceId, cnameEvidenceId];
    let target = host;

    if (!cnameResult.ok) {
      run.addLimitation(
        `MX CNAME check (${host})`,
        `CNAME lookup failed: ${cnameResult.message}`,
        cnameEvidenceId,
      );
    } else if (cnameResult.data.length > 0) {
      const chain = cnameResult.data.map(normalizeHost).filter(Boolean);
      if (chain.length > 0) {
        target = chain[chain.length - 1]!;
        run.addFinding({
          ruleId: 'M1-MX-CNAME',
          source: 'dns:mx-cname',
          evidenceIds: baseEvidenceIds,
          message: `We observed MX host ${host} (priority ${mx.priority}) for ${run.domain} at ${now}, and ${host} is a CNAME to ${chain.join(' -> ')}. RFC 2181 does not allow MX targets to be aliases.`,
          details: { mxHost: host, priority: mx.priority, cnameChain: chain, canonicalTarget: target },
        });
      }
    }

    const [aResult, aaaaResult] = await Promise.all([
      run.context.providers.dns.resolve4(target),
      run.context.providers.dns.resolve6(target),
    ]);
    const addressEvidenceId = await run.recordJson(
      'dns:mx-address',
      { name: target, mxHost: host, types: ['A', 'AAAA'], forMxOf: run.domain },
      { a: dnsResponse(aResult), aaaa: dnsResponse(aaaaResult) },
    );
    const addresses = [...(aResult.ok ? aResult.data : []), ...(aaaaResult.ok ? aaaaResult.data : [])];

    if (addresses.length === 0) {
      if (aResult.ok && aaaaResult.ok) {
        run.addFinding({
          ruleId: 'M1-MX-DANGLING',
          source: 'dns:mx-address',
          evidenceIds: [...baseEvidenceIds, addressEvidenceId],
          message: `We observed MX host ${host} (priority ${mx.priority}) for ${run.domain} at ${now}, but ${target} returned no A or AAAA records.`,
          details: { mxHost: host, priority: mx.priority, resolvedName: target, addresses: [] },
        });
      } else {
        run.addLimitation(
          `MX address lookup (${host})`,
          `A or AAAA lookup failed for ${target}; the audit cannot tell whether this MX host is dangling.`,
          addressEvidenceId,
        );
      }
      continue;
    }

    if (!smtpEnabled) {
      if (!reportedSmtpDisabled) {
        run.addLimitation('STARTTLS probe', 'STARTTLS probes are disabled by configuration; MX TLS was not checked.');
        reportedSmtpDisabled = true;
      }
      continue;
    }

    const probe = await run.context.providers.smtp.probe(host);
    const probeRequest = { host, port: 25, commands: ['EHLO', 'STARTTLS'], forMxOf: run.domain };
    const jsonArtifact = {
      name: 'observation.json',
      mediaType: 'application/json',
      content: JSON.stringify({ request: probeRequest, response: probe }, null, 2),
    };
    const probeEvidenceId = await run.recordEvidence(
      'smtp:starttls',
      probeRequest,
      probe,
      probe.reachable && probe.certificate?.pem
        ? [jsonArtifact, { name: 'mx-certificate.pem', mediaType: 'application/x-pem-file', content: probe.certificate.pem }]
        : [jsonArtifact],
    );

    if (!probe.reachable) {
      run.addLimitation(
        `STARTTLS probe (${host})`,
        `An SMTP connection to ${host} on port 25 could not be completed: ${probe.reason}`,
        probeEvidenceId,
      );
      continue;
    }

    if (!probe.starttlsSupported) {
      run.addFinding({
        ruleId: 'M1-MX-STARTTLS-MISSING',
        source: 'smtp:starttls',
        evidenceIds: [mxEvidenceId, probeEvidenceId],
        message: `We connected to MX host ${host} on port 25 at ${now} and its EHLO response did not offer STARTTLS.`,
        details: { mxHost: host, priority: mx.priority, addresses },
      });
      continue;
    }

    const certificate = probe.certificate;
    if (!certificate) {
      run.addLimitation(
        `STARTTLS probe (${host})`,
        'The MX host offered STARTTLS, but no certificate was captured during the handshake.',
        probeEvidenceId,
      );
      continue;
    }

    const invalidReasons: string[] = [];
    if (certificate.daysRemaining < 0) invalidReasons.push('the certificate has expired');
    if (!certificate.hostnameValid) invalidReasons.push('the certificate is not valid for the MX host name');
    if (!certificate.trusted) invalidReasons.push('the certificate chain is not trusted');

    const certDetails = {
      mxHost: host,
      priority: mx.priority,
      addresses,
      subject: certificate.subject,
      issuer: certificate.issuer,
      validFrom: certificate.validFrom,
      validTo: certificate.validTo,
      daysRemaining: certificate.daysRemaining,
      hostnameValid: certificate.hostnameValid,
      trusted: certificate.trusted,
    };

    if (invalidReasons.length > 0) {
      run.addFinding({
        ruleId: 'M1-MX-TLS-INVALID',
        source: 'smtp:starttls',
        evidenceIds: [mxEvidenceId, probeEvidenceId],
        message: `We completed an SMTP STARTTLS handshake with MX host ${host} at ${now}, and observed that ${invalidReasons.join('; ')}.`,
        details: certDetails,
      });
    } else if (certificate.daysRemaining <= 14) {
      run.addFinding({
        ruleId: 'M1-MX-TLS-EXPIRING',
        source: 'smtp:starttls',
        evidenceIds: [mxEvidenceId, probeEvidenceId],
        message: `We completed an SMTP STARTTLS handshake with MX host ${host} at ${now}. The certificate is valid and expires in ${certificate.daysRemaining} day(s) (on ${certificate.validTo}).`,
        details: certDetails,
      });
    }
  }
}
