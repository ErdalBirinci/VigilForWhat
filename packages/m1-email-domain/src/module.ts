import type { AuditModule, Finding } from '@vigil/core';
import { checkBimi, checkCaa, checkDkim, checkDmarc, checkDnssec, checkMtaSts, checkSpf, checkTlsRpt } from './checks/mail-auth';
import { checkNs, checkWildcard } from './checks/dns-hygiene';
import { checkMx } from './checks/mx';
import { checkRdap } from './checks/rdap';
import { checkSubdomainTakeover } from './checks/takeover';
import { getDefaultTakeoverFingerprints, type TakeoverFingerprintList } from './fingerprints';
import { createM1Run, finalizeM1Run } from './run';
import { loadM1RuleSet } from './rules';
import type { M1Context } from './types';

export interface CreateM1ModuleOptions {
  fingerprints?: TakeoverFingerprintList;
  ruleSet?: ReturnType<typeof loadM1RuleSet>;
}

/**
 * Module M1: passive email and domain security.
 * Every check uses only public DNS, RDAP, certificate/STARTTLS handshakes and a small number of
 * ordinary HTTPS GET requests. It never authenticates, submits mail, brute-forces names or scans ports.
 */
export function createM1Module(options: CreateM1ModuleOptions = {}): AuditModule<M1Context> {
  const ruleSet = options.ruleSet ?? loadM1RuleSet();
  const fingerprints = options.fingerprints ?? getDefaultTakeoverFingerprints();

  return {
    id: 'M1',
    version: ruleSet.moduleVersion,
    requiredInputs: ['domain'],
    rules: ruleSet,
    async run(context: M1Context): Promise<Finding[]> {
      const run = createM1Run(context, ruleSet);

      await checkSpf(run);
      await checkDkim(run);
      await checkDmarc(run);
      await checkMtaSts(run);
      await checkTlsRpt(run);
      await checkBimi(run);
      await checkDnssec(run);
      await checkCaa(run);
      await checkNs(run);
      await checkMx(run);
      await checkRdap(run);
      await checkWildcard(run);
      await checkSubdomainTakeover(run, fingerprints);

      finalizeM1Run(run);
      return run.findings;
    },
  };
}
