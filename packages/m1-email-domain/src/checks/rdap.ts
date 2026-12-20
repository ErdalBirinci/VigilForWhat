import type { M1Run } from '../types';

const DAY_MS = 86_400_000;

export async function checkRdap(run: M1Run): Promise<void> {
  const source = 'rdap';
  const result = await run.context.providers.rdap.lookupDomain(run.domain);
  const evidenceId = await run.recordJson(
    source,
    { domain: run.domain, method: 'RDAP domain lookup' },
    result.ok
      ? { available: true, data: result.data }
      : { available: false, code: result.code, message: result.message },
  );

  if (!result.ok) {
    const reason =
      result.code === 'NOT_FOUND'
        ? 'No RDAP object was found for this domain. The registry for this TLD may not publish RDAP data.'
        : `RDAP lookup failed: ${result.message}`;
    run.addLimitation('Domain registration (RDAP)', reason, evidenceId);
    return;
  }

  const info = result.data;
  const now = run.context.now();
  const nowMs = Date.parse(now);

  if (info.expirationDate === undefined) {
    run.addLimitation('Domain registration (RDAP)', 'The RDAP response did not include an expiration event.', evidenceId);
  } else {
    const expiryMs = Date.parse(info.expirationDate);
    if (!Number.isFinite(expiryMs)) {
      run.addLimitation('Domain registration (RDAP)', 'The RDAP expiration date could not be parsed.', evidenceId);
    } else {
      const daysRemaining = Math.floor((expiryMs - nowMs) / DAY_MS);
      const commonDetails = {
        expirationDate: info.expirationDate,
        registrationDate: info.registrationDate,
        lastChangedDate: info.lastChangedDate,
        daysRemaining,
        statuses: info.statuses,
        registrar: info.registrar,
        rdapServer: info.rdapServer,
      };
      if (daysRemaining <= 30) {
        run.addFinding({
          ruleId: 'M1-DOMAIN-EXPIRING-SOON',
          source,
          evidenceIds: [evidenceId],
          message:
            daysRemaining < 0
              ? `We observed in RDAP data at ${now} that the registration of ${run.domain} expired ${Math.abs(daysRemaining)} day(s) ago (expiration date ${info.expirationDate}).`
              : `We observed in RDAP data at ${now} that the registration of ${run.domain} expires in ${daysRemaining} day(s) (expiration date ${info.expirationDate}).`,
          details: commonDetails,
        });
      } else if (daysRemaining <= 90) {
        run.addFinding({
          ruleId: 'M1-DOMAIN-EXPIRING-90',
          source,
          evidenceIds: [evidenceId],
          message: `We observed in RDAP data at ${now} that the registration of ${run.domain} expires in ${daysRemaining} day(s) (expiration date ${info.expirationDate}).`,
          details: commonDetails,
        });
      }
    }
  }

  const normalizedStatuses = info.statuses.map((status) => status.toLowerCase().replace(/[^a-z]/g, ''));
  const transferLocked = normalizedStatuses.some((status) => status.includes('transferprohibited'));
  if (!transferLocked) {
    run.addFinding({
      ruleId: 'M1-DOMAIN-NOT-LOCKED',
      source,
      evidenceIds: [evidenceId],
      message: `We observed in RDAP data at ${now} that the status values for ${run.domain} (${info.statuses.length > 0 ? info.statuses.join(', ') : 'none'}) did not include a transfer prohibition such as clientTransferProhibited.`,
      details: {
        statuses: info.statuses,
        normalizedStatuses,
        registrar: info.registrar,
        rdapServer: info.rdapServer,
      },
    });
  }
}
