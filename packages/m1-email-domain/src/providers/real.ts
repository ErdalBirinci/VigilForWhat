import { Resolver } from 'node:dns/promises';
import type { AppConfig } from '@vigil/core';
import {
  CircuitBreaker,
  HostRateLimiter,
  QuotaTracker,
  SafeFetchError,
  TtlCache,
  safeFetch,
  withRetry,
  type HttpResponse,
} from '@vigil/net-guard';
import type {
  DnssecObservation,
  HttpObservation,
  M1DnsProvider,
  M1DnssecProvider,
  M1Providers,
  M1RdapProvider,
  RdapDomainInfo,
  SmtpProbeResult,
  SourceResult,
} from '../types';
import { probeSmtpStartTls } from './smtp';

const DNS_TTL_MS = 5 * 60 * 1000;
const RDAP_BOOTSTRAP_URL = 'https://data.iana.org/rdap/dns.json';
const RDAP_BOOTSTRAP_TTL_MS = 24 * 60 * 60 * 1000;
const DNSSEC_DOH_ENDPOINT = 'https://cloudflare-dns.com/dns-query';
const SMTP_PROBE_BUDGET = 6;

const rdapBootstrapCache = new TtlCache<Map<string, string>>({ maxEntries: 4 });

function errorCode(error: unknown): string | undefined {
  return (error as { code?: string } | undefined)?.code;
}

function createDnsProvider(config: AppConfig): M1DnsProvider {
  const resolver = new Resolver({ timeout: Math.min(config.outbound.timeoutMs, 5000), tries: 2 });
  if (config.dnsServers.length > 0) resolver.setServers(config.dnsServers);
  const quota = new QuotaTracker(config.outbound.perTargetMaxDnsQueries);
  const cache = new TtlCache<SourceResult<unknown>>({ maxEntries: 250 });

  async function queryArray<T>(key: string, run: () => Promise<T[]>): Promise<SourceResult<T[]>> {
    const cached = cache.get(key);
    if (cached) return cached as SourceResult<T[]>;
    if (!quota.tryConsume(1)) {
      return { ok: false, code: 'UNAVAILABLE', message: 'DNS query budget for this audit is exhausted.' };
    }
    let result: SourceResult<T[]>;
    try {
      const data = await withRetry(run, {
        attempts: 2,
        baseDelayMs: 150,
        maxDelayMs: 400,
        shouldRetry: (error) => !['ENODATA', 'ENOTFOUND', 'NOTFOUND'].includes(errorCode(error) ?? ''),
      });
      result = { ok: true, data };
    } catch (error) {
      const code = errorCode(error);
      if (code === 'ENODATA' || code === 'ENOTFOUND' || code === 'NOTFOUND') {
        result = { ok: true, data: [] };
      } else {
        result = { ok: false, code: 'UNAVAILABLE', message: `DNS resolver error (${code ?? 'unknown'}).` };
      }
    }
    cache.set(key, result, DNS_TTL_MS);
    return result;
  }

  return {
    resolveTxt: (name) => queryArray(`TXT:${name}`, () => resolver.resolveTxt(name)),
    resolveMx: (name) =>
      queryArray(`MX:${name}`, async () =>
        (await resolver.resolveMx(name)).map((record) => ({ exchange: record.exchange, priority: record.priority })),
      ),
    resolveNs: (name) => queryArray(`NS:${name}`, () => resolver.resolveNs(name)),
    resolveCname: (name) => queryArray(`CNAME:${name}`, () => resolver.resolveCname(name)),
    resolve4: (name) => queryArray(`A:${name}`, () => resolver.resolve4(name)),
    resolve6: (name) => queryArray(`AAAA:${name}`, () => resolver.resolve6(name)),
    resolveCaa: (name) =>
      queryArray(`CAA:${name}`, async () =>
        (await resolver.resolveCaa(name)).map((record) => ({
          critical: record.critical,
          issue: record.issue,
          issuewild: record.issuewild,
          iodef: record.iodef,
        })),
      ),
  };
}

interface GuardedFetch {
  get(url: string, options?: { headers?: Record<string, string>; attempts?: number }): Promise<SourceResult<HttpObservation>>;
}

function createGuardedFetch(config: AppConfig): GuardedFetch {
  const rateLimiter = new HostRateLimiter({ minIntervalMs: config.outbound.perHostMinIntervalMs });
  const circuitBreaker = new CircuitBreaker({
    failureThreshold: config.outbound.circuitBreakerFailures,
    cooldownMs: config.outbound.circuitBreakerCooldownMs,
  });
  const quota = new QuotaTracker(config.outbound.perTargetMaxHttpRequests);

  return {
    async get(url, options = {}) {
      const run = async (): Promise<HttpResponse> => {
        try {
          return await safeFetch(url, {
            userAgent: config.userAgent,
            timeoutMs: config.outbound.timeoutMs,
            maxBytes: config.outbound.maxBytes,
            maxRedirects: config.outbound.maxRedirects,
            rateLimiter,
            circuitBreaker,
            quota,
            headers: options.headers,
          });
        } catch (error) {
          if (error instanceof SafeFetchError) throw error;
          throw new SafeFetchError('The host could not be reached.', 'UNAVAILABLE');
        }
      };

      try {
        const response = await withRetry(run, {
          attempts: options.attempts ?? 2,
          baseDelayMs: 200,
          maxDelayMs: 500,
          shouldRetry: (error) =>
            error instanceof SafeFetchError && (error.code === 'UNAVAILABLE' || error.code === 'TIMEOUT'),
        });
        return {
          ok: true,
          data: {
            status: response.status,
            headers: response.headers,
            body: new Uint8Array(response.body),
            url: response.url,
            redirectChain: response.redirectChain,
            truncated: response.truncated,
            elapsedMs: response.elapsedMs,
          },
        };
      } catch (error) {
        if (!(error instanceof SafeFetchError)) {
          return { ok: false, code: 'UNAVAILABLE', message: 'HTTP request failed.' };
        }
        const blocked = ['SSRF_BLOCKED', 'REDIRECT_NOT_ALLOWED', 'PORT_NOT_ALLOWED', 'CREDENTIALS_NOT_ALLOWED', 'UNSUPPORTED_SCHEME', 'INVALID_URL'].includes(
          error.code,
        );
        let message = error.message;
        if (error.code === 'SSRF_BLOCKED') message = 'Outbound request blocked by the SSRF guard (non-public address or unsafe redirect).';
        else if (error.code === 'BUDGET_EXCEEDED') message = 'HTTP request budget for this audit is exhausted.';
        else if (error.code === 'CIRCUIT_OPEN') message = 'Circuit breaker open for this host after repeated failures.';
        else if (error.code === 'TIMEOUT') message = 'Request timed out.';
        else if (error.code === 'REDIRECT_NOT_ALLOWED') message = 'Redirect target was not allowed.';
        return { ok: false, code: blocked ? 'BLOCKED' : 'UNAVAILABLE', message };
      }
    },
  };
}

async function queryDoh(
  fetcher: GuardedFetch,
  domain: string,
  type: 'DS' | 'DNSKEY',
): Promise<SourceResult<{ records: string[]; ad: boolean; dnsStatus: number }>> {
  const url = `${DNSSEC_DOH_ENDPOINT}?name=${encodeURIComponent(domain)}&type=${type}`;
  const response = await fetcher.get(url, { headers: { accept: 'application/dns-json' } });
  if (!response.ok) return response;
  if (response.data.status !== 200) {
    return { ok: false, code: 'UNAVAILABLE', message: `Validating DNS-over-HTTPS resolver returned HTTP ${response.data.status}.` };
  }
  let json: unknown;
  try {
    json = JSON.parse(Buffer.from(response.data.body).toString('utf8'));
  } catch {
    return { ok: false, code: 'UNAVAILABLE', message: 'Validating DNS-over-HTTPS resolver returned invalid JSON.' };
  }
  const record = (json ?? {}) as Record<string, unknown>;
  const dnsStatus = record.Status;
  if (typeof dnsStatus !== 'number') {
    return { ok: false, code: 'UNAVAILABLE', message: 'Validating DNS-over-HTTPS resolver returned an unexpected response.' };
  }
  if (dnsStatus !== 0 && dnsStatus !== 2 && dnsStatus !== 3) {
    return { ok: false, code: 'UNAVAILABLE', message: `Validating DNS-over-HTTPS resolver returned DNS status ${dnsStatus}.` };
  }
  const wantedType = type === 'DS' ? 43 : 48;
  const answers = Array.isArray(record.Answer) ? record.Answer : [];
  const records = answers
    .filter((answer): answer is { type?: unknown; data?: unknown } => typeof answer === 'object' && answer !== null)
    .filter((answer) => answer.type === wantedType && typeof answer.data === 'string')
    .map((answer) => answer.data as string);
  return { ok: true, data: { records: dnsStatus === 3 ? [] : records, ad: record.AD === true, dnsStatus } };
}

function createDnssecProvider(fetcher: GuardedFetch): M1DnssecProvider {
  return {
    async check(domain): Promise<SourceResult<DnssecObservation>> {
      const [dsResult, dnskeyResult] = await Promise.all([queryDoh(fetcher, domain, 'DS'), queryDoh(fetcher, domain, 'DNSKEY')]);
      if (!dsResult.ok) return dsResult;
      if (!dnskeyResult.ok) return dnskeyResult;
      const bogus = dsResult.data.dnsStatus === 2 || dnskeyResult.data.dnsStatus === 2;
      return {
        ok: true,
        data: {
          ds: dsResult.data.records,
          dnskey: dnskeyResult.data.records,
          dsAuthenticated: dsResult.data.ad,
          dnskeyAuthenticated: dnskeyResult.data.ad,
          bogus,
        },
      };
    },
  };
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;
}

function parseRdapDomain(payload: unknown, rdapServer: string): RdapDomainInfo | undefined {
  const root = asRecord(payload);
  if (!root) return undefined;
  const events = Array.isArray(root.events) ? root.events : [];
  const eventDates = new Map<string, string>();
  for (const event of events) {
    const entry = asRecord(event);
    if (!entry) continue;
    const action = typeof entry.eventAction === 'string' ? entry.eventAction.toLowerCase() : '';
    const date = typeof entry.eventDate === 'string' ? entry.eventDate : undefined;
    if (action && date) eventDates.set(action, date);
  }
  const statuses = Array.isArray(root.status) ? root.status.filter((status): status is string => typeof status === 'string') : [];

  let registrar: string | undefined;
  const entities = Array.isArray(root.entities) ? root.entities : [];
  for (const entity of entities) {
    const entry = asRecord(entity);
    if (!entry) continue;
    const roles = Array.isArray(entry.roles) ? entry.roles : [];
    if (!roles.includes('registrar')) continue;
    const vcard = Array.isArray(entry.vcardArray) ? entry.vcardArray : [];
    const properties = Array.isArray(vcard[1]) ? vcard[1] : [];
    for (const property of properties) {
      if (!Array.isArray(property)) continue;
      if (property[0] === 'fn' && typeof property[3] === 'string') {
        registrar = property[3];
        break;
      }
    }
    if (registrar) break;
  }

  return {
    expirationDate: eventDates.get('expiration'),
    registrationDate: eventDates.get('registration'),
    lastChangedDate: eventDates.get('last changed') ?? eventDates.get('last update of rdap database'),
    statuses,
    registrar,
    rdapServer,
  };
}

async function loadRdapBootstrap(fetcher: GuardedFetch): Promise<SourceResult<Map<string, string>>> {
  try {
    const map = await rdapBootstrapCache.getOrLoad('iana-dns', RDAP_BOOTSTRAP_TTL_MS, async () => {
      const response = await fetcher.get(RDAP_BOOTSTRAP_URL, { headers: { accept: 'application/json' }, attempts: 2 });
      if (!response.ok) throw new Error(response.message);
      if (response.data.status !== 200) throw new Error(`RDAP bootstrap returned HTTP ${response.data.status}.`);
      const parsed = JSON.parse(Buffer.from(response.data.body).toString('utf8')) as { services?: unknown };
      if (!Array.isArray(parsed.services)) throw new Error('RDAP bootstrap has an unexpected format.');
      const result = new Map<string, string>();
      for (const service of parsed.services) {
        if (!Array.isArray(service) || !Array.isArray(service[0]) || !Array.isArray(service[1])) continue;
        const urls = service[1].filter((url): url is string => typeof url === 'string' && /^https?:\/\//i.test(url));
        const chosen = urls.find((url) => url.toLowerCase().startsWith('https://')) ?? urls[0];
        if (!chosen) continue;
        for (const tld of service[0]) {
          if (typeof tld === 'string' && tld) result.set(tld.toLowerCase(), chosen);
        }
      }
      if (result.size === 0) throw new Error('RDAP bootstrap contained no usable services.');
      return result;
    });
    return { ok: true, data: map };
  } catch (error) {
    return {
      ok: false,
      code: 'UNAVAILABLE',
      message: error instanceof Error ? error.message : 'RDAP bootstrap could not be loaded.',
    };
  }
}

function createRdapProvider(fetcher: GuardedFetch): M1RdapProvider {
  return {
    async lookupDomain(domain): Promise<SourceResult<RdapDomainInfo>> {
      const tld = domain.split('.').pop()?.toLowerCase() ?? '';
      if (!tld) return { ok: false, code: 'UNAVAILABLE', message: 'The domain has no top-level domain.' };
      const bootstrap = await loadRdapBootstrap(fetcher);
      if (!bootstrap.ok) return bootstrap;
      const base = bootstrap.data.get(tld);
      if (!base) {
        return { ok: false, code: 'NOT_FOUND', message: 'No RDAP bootstrap entry exists for this top-level domain.' };
      }
      const url = `${base.replace(/\/+$/, '')}/domain/${encodeURIComponent(domain)}`;
      const response = await fetcher.get(url, { headers: { accept: 'application/rdap+json, application/json' } });
      if (!response.ok) return response;
      if (response.data.status === 404) {
        return { ok: false, code: 'NOT_FOUND', message: 'The registry returned no RDAP object for this domain.' };
      }
      if (response.data.status !== 200) {
        return { ok: false, code: 'UNAVAILABLE', message: `RDAP server returned HTTP ${response.data.status}.` };
      }
      let payload: unknown;
      try {
        payload = JSON.parse(Buffer.from(response.data.body).toString('utf8'));
      } catch {
        return { ok: false, code: 'UNAVAILABLE', message: 'RDAP server returned invalid JSON.' };
      }
      const info = parseRdapDomain(payload, base);
      if (!info) return { ok: false, code: 'UNAVAILABLE', message: 'RDAP server returned an unexpected data structure.' };
      return { ok: true, data: info };
    },
  };
}

/** Builds the real providers for one audit. The budget, cache and rate limiter are per-audit (except the RDAP bootstrap cache). */
export function createRealM1Providers(config: AppConfig): M1Providers {
  const fetcher = createGuardedFetch(config);
  const dns = createDnsProvider(config);
  const smtpQuota = new QuotaTracker(SMTP_PROBE_BUDGET);
  let ehloName = 'vigilforwhat.example';
  try {
    ehloName = new URL(config.contactUrl).hostname || ehloName;
  } catch {
    // Keep the fallback label. Configuration validation already checks CONTACT_URL.
  }

  return {
    dns,
    http: {
      get: (url: string) => fetcher.get(url),
    },
    rdap: createRdapProvider(fetcher),
    dnssec: createDnssecProvider(fetcher),
    smtp: {
      async probe(mxHost: string): Promise<SmtpProbeResult> {
        if (!config.smtp.enabled) return { reachable: false, reason: 'SMTP probes are disabled by configuration' };
        if (!smtpQuota.tryConsume(1)) return { reachable: false, reason: 'SMTP probe budget for this audit is exhausted' };
        return probeSmtpStartTls(mxHost, { timeoutMs: config.smtp.timeoutMs, ehloName });
      },
    },
  };
}
