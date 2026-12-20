import type {
  EvidenceRecordInput,
  Finding,
  FindingDraft,
  RuleDefinition,
  RuleSet,
} from '@vigil/core';

export type SourceErrorCode = 'UNAVAILABLE' | 'BLOCKED' | 'NOT_FOUND';

export type SourceResult<T> = { ok: true; data: T } | { ok: false; code: SourceErrorCode; message: string };

export interface MxRecord {
  exchange: string;
  priority: number;
}

export interface CaaRecord {
  critical: number;
  issue?: string;
  issuewild?: string;
  iodef?: string;
}

export interface M1DnsProvider {
  resolveTxt(name: string): Promise<SourceResult<string[][]>>;
  resolveMx(name: string): Promise<SourceResult<MxRecord[]>>;
  resolveNs(name: string): Promise<SourceResult<string[]>>;
  resolveCname(name: string): Promise<SourceResult<string[]>>;
  resolve4(name: string): Promise<SourceResult<string[]>>;
  resolve6(name: string): Promise<SourceResult<string[]>>;
  resolveCaa(name: string): Promise<SourceResult<CaaRecord[]>>;
}

export interface HttpObservation {
  status: number;
  headers: Record<string, string>;
  body: Uint8Array;
  url: string;
  redirectChain: string[];
  truncated: boolean;
  elapsedMs: number;
}

export interface M1HttpProvider {
  get(url: string): Promise<SourceResult<HttpObservation>>;
}

export interface RdapDomainInfo {
  expirationDate?: string;
  registrationDate?: string;
  lastChangedDate?: string;
  statuses: string[];
  registrar?: string;
  rdapServer?: string;
}

export interface M1RdapProvider {
  lookupDomain(domain: string): Promise<SourceResult<RdapDomainInfo>>;
}

export interface DnssecObservation {
  ds: string[];
  dnskey: string[];
  dsAuthenticated: boolean;
  dnskeyAuthenticated: boolean;
  bogus?: boolean;
}

export interface M1DnssecProvider {
  check(domain: string): Promise<SourceResult<DnssecObservation>>;
}

export interface SmtpCertificate {
  validFrom: string;
  validTo: string;
  daysRemaining: number;
  hostnameValid: boolean;
  trusted: boolean;
  pem: string;
  subject?: string;
  issuer?: string;
}

export type SmtpProbeResult =
  | { reachable: true; starttlsSupported: boolean; certificate?: SmtpCertificate }
  | { reachable: false; reason: string };

export interface M1SmtpProvider {
  probe(mxHost: string): Promise<SmtpProbeResult>;
}

export interface M1Providers {
  dns: M1DnsProvider;
  http: M1HttpProvider;
  rdap: M1RdapProvider;
  dnssec: M1DnssecProvider;
  smtp: M1SmtpProvider;
}

export interface M1Options {
  candidateLabels?: string[];
  dkimSelectors?: string[];
  enableSmtpProbe?: boolean;
}

export interface M1Context {
  auditId: string;
  domain: string;
  now: () => string;
  idGenerator: () => string;
  recordEvidence: (input: EvidenceRecordInput) => Promise<string>;
  providers: M1Providers;
  options?: M1Options;
}

export interface M1Limitation {
  check: string;
  reason: string;
  evidenceId?: string;
}

export interface M1Run {
  context: M1Context;
  domain: string;
  ruleSet: RuleSet;
  rulesById: Map<string, RuleDefinition>;
  findings: Finding[];
  limitations: M1Limitation[];
  addFinding(draft: FindingDraft): Finding;
  addLimitation(check: string, reason: string, evidenceId?: string): void;
  recordEvidence(source: string, request: unknown, response: unknown, artifacts?: EvidenceRecordInput['artifacts']): Promise<string>;
  recordJson(source: string, request: unknown, response: unknown): Promise<string>;
}
