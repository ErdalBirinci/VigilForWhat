import { readFileSync } from 'node:fs';
import type { FastifyInstance } from 'fastify';
import {
  loadConfig,
  MemoryArtifactStore,
  silentLogger,
  type AppConfig,
  type AuditRecord,
} from '@vigil/core';
import {
  loadM1RuleSet,
  type CaaRecord,
  type DnssecObservation,
  type M1DnsProvider,
  type M1HttpProvider,
  type M1Providers,
  type M1SmtpProvider,
  type MxRecord,
  type RdapDomainInfo,
  type SmtpProbeResult,
  type SourceResult,
} from '@vigil/m1-email-domain';
import { loadLegalSource, type LegalSource } from '@vigil/legal';
import { buildApp } from '../src/app';
import { MemoryJobQueue } from '../src/queue/memory';
import type { JobQueue } from '../src/queue/types';
import type { OwnershipProviders } from '../src/services/audit-service';
import type { CaptchaVerifier } from '../src/services/captcha';
import { EmailService, MemoryEmailSender } from '../src/services/email';
import { createAuditRunner, type AuditRunner } from '../src/services/runner';
import type { StripeGateway } from '../src/services/stripe-gateway';
import { MemoryAuditStore } from '../src/store/memory';
import type { AuditStore } from '../src/store/types';

interface RecordedFixture {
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

function key(value: string): string {
  return value.trim().toLowerCase().replace(/\.$/, '');
}

function loadFixtureFile(name: string): RecordedFixture {
  return JSON.parse(readFileSync(new URL(`../../../packages/m1-email-domain/test/fixtures/${name}`, import.meta.url), 'utf8')) as RecordedFixture;
}

function createFixtureProviders(fixture: RecordedFixture): M1Providers {
  const down = new Set(fixture.unavailable ?? []);
  const dnsData = fixture.dns ?? {};
  const unavailable = <T>(): SourceResult<T> => ({ ok: false, code: 'UNAVAILABLE', message: 'Recorded fixture: source unavailable' });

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
      for (const [name, value] of Object.entries(entry.headers ?? { 'content-type': 'text/html' })) headers[name.toLowerCase()] = value;
      const body = Buffer.from(entry.body ?? '', 'utf8');
      return {
        ok: true,
        data: { status: entry.status, headers, body: new Uint8Array(body), url, redirectChain: [url], truncated: false, elapsedMs: 1 },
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

export interface VerificationOverrides {
  txtRecords: Map<string, string[]>;
  files: Map<string, { status: number; body: string }>;
}

export interface Harness {
  app: FastifyInstance;
  store: AuditStore;
  artifactStore: MemoryArtifactStore;
  queue: MemoryJobQueue;
  config: AppConfig;
  ruleSet: ReturnType<typeof loadM1RuleSet>;
  runner: AuditRunner;
  verification: VerificationOverrides;
  clock: { now: () => Date; advance: (ms: number) => void; iso: () => string };
  fixture: RecordedFixture;
  legalSource: LegalSource;
  emailSender: MemoryEmailSender;
  emailService: EmailService;
  stripeGateway?: StripeGateway;
  captchaVerifier?: CaptchaVerifier;
}

export interface HarnessOptions {
  fixture?: string;
  env?: Record<string, string>;
  store?: AuditStore;
  queue?: JobQueue & { waitForIdle?: () => Promise<void> };
  createProviders?: () => M1Providers;
  http?: Record<string, { status: number; headers?: Record<string, string>; body?: string }>;
  stripeGateway?: StripeGateway;
  captchaVerifier?: CaptchaVerifier;
  legalSource?: LegalSource;
  emailSender?: MemoryEmailSender;
}

export async function createHarness(options: HarnessOptions = {}): Promise<Harness> {
  const config = loadConfig({
    NODE_ENV: 'test',
    STORE_DRIVER: 'memory',
    QUEUE_DRIVER: 'memory',
    ARTIFACT_DRIVER: 'memory',
    PUBLIC_WEB_URL: 'https://verify.vigil.test',
    WEB_ORIGIN: 'http://127.0.0.1:3000',
    ADMIN_OVERRIDE_TOKEN: 'test-admin-token',
    ...options.env,
  } as NodeJS.ProcessEnv);
  const store = options.store ?? new MemoryAuditStore();
  const artifactStore = new MemoryArtifactStore();
  const queue = (options.queue as MemoryJobQueue | undefined) ?? new MemoryJobQueue();
  const fixture = loadFixtureFile(options.fixture ?? 'weak-domain.json');
  if (options.http) fixture.http = { ...(fixture.http ?? {}), ...options.http };
  let nowMs = Date.parse('2026-12-20T10:00:00.000Z');
  const clock = {
    now: () => new Date(nowMs),
    advance: (ms: number) => {
      nowMs += ms;
    },
    iso: () => new Date(nowMs).toISOString(),
  };
  const verification: VerificationOverrides = { txtRecords: new Map(), files: new Map() };
  const createVerificationProviders = (): OwnershipProviders => ({
    dns: {
      async resolveTxt(name) {
        const records = verification.txtRecords.get(key(name));
        if (records === undefined) return { ok: true, data: [] };
        return { ok: true, data: records.map((record) => [record]) };
      },
    },
    http: {
      async get(url) {
        const file = verification.files.get(url);
        if (!file) return { ok: false, code: 'NOT_FOUND', message: 'No verification file is configured in the test' };
        const body = Buffer.from(file.body, 'utf8');
        return {
          ok: true,
          data: {
            status: file.status,
            headers: { 'content-type': 'text/plain; charset=utf-8' },
            body: new Uint8Array(body),
            url,
            redirectChain: [url],
            truncated: false,
            elapsedMs: 1,
          },
        };
      },
    },
  });

  const ruleSet = loadM1RuleSet();
  const legalSource = options.legalSource ?? loadLegalSource();
  const emailSender = options.emailSender ?? new MemoryEmailSender();
  const emailService = new EmailService({ store, config, sender: emailSender, now: clock.now, logger: silentLogger });
  const runner = createAuditRunner({
    store,
    artifactStore,
    config,
    ruleSet,
    createProviders: options.createProviders ?? (() => createFixtureProviders(fixture)),
    notifier: emailService,
    now: clock.now,
    logger: silentLogger,
  });
  queue.process((auditId) => runner.run(auditId));

  const app = await buildApp({
    config,
    store,
    artifactStore,
    queue,
    ruleSet,
    createVerificationProviders,
    legalSource,
    emailService,
    ...(options.stripeGateway ? { stripeGateway: options.stripeGateway } : {}),
    ...(options.captchaVerifier ? { captchaVerifier: options.captchaVerifier } : {}),
    logger: silentLogger,
    now: clock.now,
  });

  return {
    app,
    store,
    artifactStore,
    queue,
    config,
    ruleSet,
    runner,
    verification,
    clock,
    fixture,
    legalSource,
    emailSender,
    emailService,
    ...(options.stripeGateway ? { stripeGateway: options.stripeGateway } : {}),
    ...(options.captchaVerifier ? { captchaVerifier: options.captchaVerifier } : {}),
  };
}

export const DEFAULT_CONFIRMATIONS = { passiveOnly: true, noLegalAdvice: true } as const;

export async function postAudit(
  app: FastifyInstance,
  overrides: Record<string, unknown> = {},
  headers: Record<string, string> = {},
): Promise<ReturnType<FastifyInstance['inject']>> {
  return app.inject({
    method: 'POST',
    url: '/api/audits',
    headers: { 'content-type': 'application/json', ...headers },
    payload: JSON.stringify({
      domain: 'acme-corp.com',
      basis: 'owner',
      confirmations: DEFAULT_CONFIRMATIONS,
      ...overrides,
    }),
  });
}

export async function getAudit(app: FastifyInstance, id: string): Promise<AuditRecord> {
  const response = await app.inject({ method: 'GET', url: `/api/audits/${id}` });
  if (response.statusCode !== 200) throw new Error(`GET audit failed: ${response.statusCode} ${response.body}`);
  return response.json().audit as AuditRecord;
}

export async function createVerifiedQueuedAudit(
  app: FastifyInstance,
  verification: VerificationOverrides,
  overrides: Record<string, unknown> = {},
  headers: Record<string, string> = {},
): Promise<{ id: string; createBody: any }> {
  const created = await postAudit(app, overrides, headers);
  if (created.statusCode !== 201) throw new Error(`create failed: ${created.statusCode} ${created.body}`);
  const createBody = created.json();
  const id = createBody.audit.id as string;
  verification.txtRecords.set(createBody.verification.challengeHost, [createBody.verification.recordValue]);
  const verified = await app.inject({
    method: 'POST',
    url: `/api/audits/${id}/verify`,
    headers: { 'content-type': 'application/json' },
    payload: JSON.stringify({ method: 'dns_txt' }),
  });
  if (verified.statusCode !== 200) throw new Error(`verify failed: ${verified.statusCode} ${verified.body}`);
  return { id, createBody };
}

export async function waitForCompletion(harness: Harness, auditId: string): Promise<AuditRecord> {
  await harness.queue.waitForIdle();
  return getAudit(harness.app, auditId);
}
