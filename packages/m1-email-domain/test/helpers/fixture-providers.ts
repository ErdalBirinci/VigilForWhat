import { readFileSync } from 'node:fs';
import type {
  CaaRecord,
  DnssecObservation,
  M1DnsProvider,
  M1HttpProvider,
  M1Providers,
  M1SmtpProvider,
  MxRecord,
  RdapDomainInfo,
  SmtpProbeResult,
  SourceResult,
} from '../../src';

export interface RecordedFixture {
  description?: string;
  recordedAt?: string;
  unavailable?: string[];
  dns?: {
    txt?: Record<string, string[]>;
    mx?: Record<string, MxRecord[]>;
    ns?: Record<string, string[]>;
    cname?: Record<string, string[]>;
    a?: Record<string, string[]>;
    aaaa?: Record<string, string[]>;
    caa?: Record<string, CaaRecord[]>;
  };
  http?: Record<string, { status: number; headers?: Record<string, string>; body?: string }>;
  rdap?: RdapDomainInfo | { unavailable: true; message?: string } | { notFound: true };
  dnssec?: DnssecObservation | { unavailable: true; message?: string };
  smtp?: Record<string, SmtpProbeResult>;
}

export function loadFixture(name: string): RecordedFixture {
  const url = new URL(`../fixtures/${name}`, import.meta.url);
  return JSON.parse(readFileSync(url, 'utf8')) as RecordedFixture;
}

export function cloneFixture(fixture: RecordedFixture, mutate: (copy: RecordedFixture) => void): RecordedFixture {
  const copy = JSON.parse(JSON.stringify(fixture)) as RecordedFixture;
  mutate(copy);
  return copy;
}

function key(value: string): string {
  return value.trim().toLowerCase().replace(/\.$/, '');
}

function unavailable<T>(): SourceResult<T> {
  return { ok: false, code: 'UNAVAILABLE', message: 'Recorded fixture: source unavailable' };
}

/** Recorded, network-free providers for tests. Every method returns only data from the fixture JSON. */
export function createFixtureProviders(fixture: RecordedFixture): M1Providers {
  const down = new Set(fixture.unavailable ?? []);
  const dnsData = fixture.dns ?? {};

  const dns: M1DnsProvider = {
    async resolveTxt(name) {
      const nameKey = key(name);
      if (down.has(`txt:${nameKey}`)) return unavailable();
      return { ok: true, data: (dnsData.txt?.[nameKey] ?? []).map((record) => [record]) };
    },
    async resolveMx(name) {
      const nameKey = key(name);
      if (down.has(`mx:${nameKey}`)) return unavailable();
      return { ok: true, data: (dnsData.mx?.[nameKey] ?? []).map((record) => ({ ...record })) };
    },
    async resolveNs(name) {
      const nameKey = key(name);
      if (down.has(`ns:${nameKey}`)) return unavailable();
      return { ok: true, data: [...(dnsData.ns?.[nameKey] ?? [])] };
    },
    async resolveCname(name) {
      const nameKey = key(name);
      if (down.has(`cname:${nameKey}`)) return unavailable();
      return { ok: true, data: [...(dnsData.cname?.[nameKey] ?? [])] };
    },
    async resolve4(name) {
      const nameKey = key(name);
      if (down.has(`a:${nameKey}`)) return unavailable();
      return { ok: true, data: [...(dnsData.a?.[nameKey] ?? [])] };
    },
    async resolve6(name) {
      const nameKey = key(name);
      if (down.has(`aaaa:${nameKey}`)) return unavailable();
      return { ok: true, data: [...(dnsData.aaaa?.[nameKey] ?? [])] };
    },
    async resolveCaa(name) {
      const nameKey = key(name);
      if (down.has(`caa:${nameKey}`)) return unavailable();
      return { ok: true, data: (dnsData.caa?.[nameKey] ?? []).map((record) => ({ ...record })) };
    },
  };

  const http: M1HttpProvider = {
    async get(url) {
      if (down.has(`http:${url}`)) return unavailable();
      const entry = fixture.http?.[url];
      if (!entry) return { ok: false, code: 'NOT_FOUND', message: `Recorded fixture has no HTTP response for ${url}` };
      const headers: Record<string, string> = {};
      for (const [headerName, value] of Object.entries(entry.headers ?? { 'content-type': 'text/html' })) {
        headers[headerName.toLowerCase()] = value;
      }
      const body = Buffer.from(entry.body ?? '', 'utf8');
      return {
        ok: true,
        data: {
          status: entry.status,
          headers,
          body: new Uint8Array(body),
          url,
          redirectChain: [url],
          truncated: false,
          elapsedMs: 1,
        },
      };
    },
  };

  const rdap: M1Providers['rdap'] = {
    async lookupDomain() {
      if (down.has('rdap')) return unavailable();
      const entry = fixture.rdap;
      if (!entry) return { ok: false, code: 'UNAVAILABLE', message: 'Recorded fixture: no RDAP entry' };
      if ('unavailable' in entry) return { ok: false, code: 'UNAVAILABLE', message: entry.message ?? 'Recorded fixture: RDAP unavailable' };
      if ('notFound' in entry) return { ok: false, code: 'NOT_FOUND', message: 'Recorded fixture: RDAP not found' };
      return { ok: true, data: { ...entry, statuses: [...entry.statuses] } };
    },
  };

  const dnssec: M1Providers['dnssec'] = {
    async check() {
      if (down.has('dnssec')) return unavailable();
      const entry = fixture.dnssec;
      if (!entry) return { ok: false, code: 'UNAVAILABLE', message: 'Recorded fixture: no DNSSEC entry' };
      if ('unavailable' in entry) return { ok: false, code: 'UNAVAILABLE', message: entry.message ?? 'Recorded fixture: DNSSEC unavailable' };
      return { ok: true, data: { ...entry, ds: [...entry.ds], dnskey: [...entry.dnskey] } };
    },
  };

  const smtp: M1SmtpProvider = {
    async probe(mxHost) {
      const hostKey = key(mxHost);
      if (down.has(`smtp:${hostKey}`)) return { reachable: false, reason: 'Recorded fixture: source unavailable' };
      const entry = fixture.smtp?.[hostKey];
      if (!entry) return { reachable: false, reason: 'Recorded fixture: no SMTP response' };
      return JSON.parse(JSON.stringify(entry)) as SmtpProbeResult;
    },
  };

  return { dns, http, rdap, dnssec, smtp };
}
