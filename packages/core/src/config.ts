import { resolve } from 'node:path';
import { z } from 'zod';
import type { S3ArtifactStoreConfig } from './artifacts';
import type { LogLevel } from './logger';

export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ConfigError';
  }
}

const optionalString = z.preprocess(
  (value) => (value === '' || value === undefined ? undefined : value),
  z.string().trim().min(1).optional(),
);

const booleanFromEnv = (defaultValue: boolean) =>
  z.preprocess((value) => {
    if (value === undefined || value === '') return defaultValue;
    if (typeof value === 'boolean') return value;
    const normalized = String(value).trim().toLowerCase();
    if (['true', '1', 'yes', 'on'].includes(normalized)) return true;
    if (['false', '0', 'no', 'off'].includes(normalized)) return false;
    return value;
  }, z.boolean());

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  HOST: z.string().trim().min(1).default('127.0.0.1'),
  PORT: z.coerce.number().int().min(1).max(65535).default(3001),
  WEB_ORIGIN: z.string().trim().url().default('http://127.0.0.1:3000'),
  PUBLIC_WEB_URL: optionalString,
  CONTACT_URL: z.string().trim().url().default('https://vigilforwhat.example/contact'),
  ABUSE_EMAIL: z.string().trim().email().default('abuse@vigilforwhat.example'),
  STORE_DRIVER: z.enum(['json', 'memory', 'postgres']).optional(),
  DATABASE_URL: optionalString,
  DATA_DIR: z.string().trim().min(1).default('./.data'),
  QUEUE_DRIVER: z.enum(['memory', 'bullmq']).optional(),
  REDIS_URL: optionalString,
  ARTIFACT_DRIVER: z.enum(['local', 'memory', 's3']).default('local'),
  S3_BUCKET: optionalString,
  S3_REGION: z.string().trim().min(1).default('eu-central-1'),
  S3_ENDPOINT: optionalString,
  S3_ACCESS_KEY_ID: optionalString,
  S3_SECRET_ACCESS_KEY: optionalString,
  S3_FORCE_PATH_STYLE: booleanFromEnv(true),
  DNS_SERVERS: optionalString,
  VIGIL_USER_AGENT: optionalString,
  OUTBOUND_TIMEOUT_MS: z.coerce.number().int().min(500).max(60000).default(8000),
  OUTBOUND_MAX_BYTES: z.coerce.number().int().min(1024).max(5_000_000).default(524_288),
  OUTBOUND_MAX_REDIRECTS: z.coerce.number().int().min(0).max(10).default(5),
  OUTBOUND_PER_HOST_MIN_INTERVAL_MS: z.coerce.number().int().min(0).max(10000).default(1000),
  OUTBOUND_PER_TARGET_MAX_HTTP_REQUESTS: z.coerce.number().int().min(1).max(500).default(30),
  OUTBOUND_PER_TARGET_MAX_DNS_QUERIES: z.coerce.number().int().min(1).max(1000).default(150),
  OUTBOUND_CIRCUIT_FAILURES: z.coerce.number().int().min(1).max(20).default(4),
  OUTBOUND_CIRCUIT_COOLDOWN_MS: z.coerce.number().int().min(1000).max(600000).default(60000),
  ENABLE_SMTP_PROBE: booleanFromEnv(true),
  SMTP_TIMEOUT_MS: z.coerce.number().int().min(500).max(30000).default(5000),
  AUDITS_PER_IP_PER_HOUR: z.coerce.number().int().min(1).max(10000).default(20),
  AUDITS_PER_TARGET_PER_HOUR: z.coerce.number().int().min(1).max(1000).default(5),
  VERIFY_ATTEMPTS_PER_10_MIN: z.coerce.number().int().min(1).max(1000).default(10),
  VERIFICATION_TTL_HOURS: z.coerce.number().int().min(1).max(720).default(72),
  ADMIN_OVERRIDE_TOKEN: optionalString,
  TRUST_PROXY: booleanFromEnv(false),
  LOG_LEVEL: z.enum(['debug', 'info', 'warn', 'error']).default('info'),
  JOB_TIMEOUT_MS: z.coerce.number().int().min(1000).max(600000).default(120000),
  CREDIT_TOKEN_SECRET: optionalString,
  STRIPE_SECRET_KEY: optionalString,
  STRIPE_WEBHOOK_SECRET: optionalString,
  STRIPE_AUTOMATIC_TAX: booleanFromEnv(false),
  STRIPE_INVOICE_CREATION: booleanFromEnv(true),
  RESEND_API_KEY: optionalString,
  EMAIL_FROM: optionalString,
  TURNSTILE_SITE_KEY: optionalString,
  TURNSTILE_SECRET_KEY: optionalString,
  MINI_SCANS_PER_IP_PER_HOUR: z.coerce.number().int().min(1).max(10000).default(5),
  MINI_SCANS_PER_TARGET_PER_DAY: z.coerce.number().int().min(1).max(1000).default(1),
  MINI_SCANS_PER_DAY: z.coerce.number().int().min(1).max(100000).default(50),
  UNLOCK_ATTEMPTS_PER_10_MIN: z.coerce.number().int().min(1).max(1000).default(10),
  CHECKOUTS_PER_IP_PER_HOUR: z.coerce.number().int().min(1).max(10000).default(20),
});

function stripTrailingSlash(url: string): string {
  return url.replace(/\/+$/, '');
}

export interface AppConfig {
  nodeEnv: 'development' | 'test' | 'production';
  host: string;
  port: number;
  webOrigin: string;
  publicWebUrl: string;
  contactUrl: string;
  abuseEmail: string;
  storeDriver: 'json' | 'memory' | 'postgres';
  databaseUrl?: string;
  dataDir: string;
  queueDriver: 'memory' | 'bullmq';
  redisUrl?: string;
  artifactDriver: 'local' | 'memory' | 's3';
  s3?: S3ArtifactStoreConfig;
  dnsServers: string[];
  userAgent: string;
  outbound: {
    timeoutMs: number;
    maxBytes: number;
    maxRedirects: number;
    perHostMinIntervalMs: number;
    perTargetMaxHttpRequests: number;
    perTargetMaxDnsQueries: number;
    circuitBreakerFailures: number;
    circuitBreakerCooldownMs: number;
  };
  smtp: {
    enabled: boolean;
    timeoutMs: number;
  };
  limits: {
    auditsPerIpPerHour: number;
    auditsPerTargetPerHour: number;
    verifyAttemptsPerAuditPer10Min: number;
    miniScansPerIpPerHour: number;
    miniScansPerTargetPerDay: number;
    miniScansPerDay: number;
    unlockAttemptsPerAuditPer10Min: number;
    checkoutsPerIpPerHour: number;
  };
  verification: {
    tokenTtlHours: number;
    txtPrefix: string;
    wellKnownPath: string;
  };
  signingSecret: string;
  stripe: {
    secretKey?: string;
    webhookSecret?: string;
    automaticTax: boolean;
    invoiceCreation: boolean;
  };
  email: {
    resendApiKey?: string;
    from: string;
  };
  captcha: {
    provider: 'turnstile' | 'local' | 'disabled';
    turnstileSiteKey?: string;
    turnstileSecretKey?: string;
  };
  adminOverrideToken?: string;
  trustProxy: boolean;
  logLevel: LogLevel;
  jobTimeoutMs: number;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const parsed = envSchema.safeParse(env);
  if (!parsed.success) {
    const details = parsed.error.issues.map((issue) => `${issue.path.join('.') || 'env'}: ${issue.message}`).join('; ');
    throw new ConfigError(`Invalid configuration: ${details}`);
  }
  const data = parsed.data;
  const storeDriver = data.STORE_DRIVER ?? (data.DATABASE_URL ? 'postgres' : 'json');
  const queueDriver = data.QUEUE_DRIVER ?? (data.REDIS_URL ? 'bullmq' : 'memory');

  if (storeDriver === 'postgres' && !data.DATABASE_URL) {
    throw new ConfigError('STORE_DRIVER=postgres requires DATABASE_URL');
  }
  if (queueDriver === 'bullmq' && !data.REDIS_URL) {
    throw new ConfigError('QUEUE_DRIVER=bullmq requires REDIS_URL');
  }
  if (data.ARTIFACT_DRIVER === 's3' && !data.S3_BUCKET) {
    throw new ConfigError('ARTIFACT_DRIVER=s3 requires S3_BUCKET');
  }
  if (data.ARTIFACT_DRIVER === 's3' && Boolean(data.S3_ACCESS_KEY_ID) !== Boolean(data.S3_SECRET_ACCESS_KEY)) {
    throw new ConfigError('S3_ACCESS_KEY_ID and S3_SECRET_ACCESS_KEY must be set together');
  }
  if (Boolean(data.STRIPE_SECRET_KEY) !== Boolean(data.STRIPE_WEBHOOK_SECRET)) {
    throw new ConfigError('STRIPE_SECRET_KEY and STRIPE_WEBHOOK_SECRET must be set together');
  }
  if (Boolean(data.TURNSTILE_SITE_KEY) !== Boolean(data.TURNSTILE_SECRET_KEY)) {
    throw new ConfigError('TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY must be set together');
  }
  if (data.NODE_ENV === 'production' && !data.CREDIT_TOKEN_SECRET) {
    throw new ConfigError('CREDIT_TOKEN_SECRET is required in production');
  }

  const publicWebUrl = stripTrailingSlash(data.PUBLIC_WEB_URL ?? data.WEB_ORIGIN);
  const webOrigin = stripTrailingSlash(data.WEB_ORIGIN);
  const userAgent = data.VIGIL_USER_AGENT ?? `VigilForWhat-AuditBot/0.1 (+${data.CONTACT_URL})`;
  const captchaEnabled = Boolean(data.TURNSTILE_SITE_KEY && data.TURNSTILE_SECRET_KEY);

  return {
    nodeEnv: data.NODE_ENV,
    host: data.HOST,
    port: data.PORT,
    webOrigin,
    publicWebUrl,
    contactUrl: data.CONTACT_URL,
    abuseEmail: data.ABUSE_EMAIL,
    storeDriver,
    databaseUrl: data.DATABASE_URL,
    dataDir: resolve(data.DATA_DIR),
    queueDriver,
    redisUrl: data.REDIS_URL,
    artifactDriver: data.ARTIFACT_DRIVER,
    s3:
      data.ARTIFACT_DRIVER === 's3'
        ? {
            bucket: data.S3_BUCKET!,
            region: data.S3_REGION,
            endpoint: data.S3_ENDPOINT,
            accessKeyId: data.S3_ACCESS_KEY_ID,
            secretAccessKey: data.S3_SECRET_ACCESS_KEY,
            forcePathStyle: data.S3_FORCE_PATH_STYLE,
          }
        : undefined,
    dnsServers: data.DNS_SERVERS
      ? data.DNS_SERVERS.split(',')
          .map((server) => server.trim())
          .filter(Boolean)
      : [],
    userAgent,
    outbound: {
      timeoutMs: data.OUTBOUND_TIMEOUT_MS,
      maxBytes: data.OUTBOUND_MAX_BYTES,
      maxRedirects: data.OUTBOUND_MAX_REDIRECTS,
      perHostMinIntervalMs: data.OUTBOUND_PER_HOST_MIN_INTERVAL_MS,
      perTargetMaxHttpRequests: data.OUTBOUND_PER_TARGET_MAX_HTTP_REQUESTS,
      perTargetMaxDnsQueries: data.OUTBOUND_PER_TARGET_MAX_DNS_QUERIES,
      circuitBreakerFailures: data.OUTBOUND_CIRCUIT_FAILURES,
      circuitBreakerCooldownMs: data.OUTBOUND_CIRCUIT_COOLDOWN_MS,
    },
    smtp: {
      enabled: data.ENABLE_SMTP_PROBE,
      timeoutMs: data.SMTP_TIMEOUT_MS,
    },
    limits: {
      auditsPerIpPerHour: data.AUDITS_PER_IP_PER_HOUR,
      auditsPerTargetPerHour: data.AUDITS_PER_TARGET_PER_HOUR,
      verifyAttemptsPerAuditPer10Min: data.VERIFY_ATTEMPTS_PER_10_MIN,
      miniScansPerIpPerHour: data.MINI_SCANS_PER_IP_PER_HOUR,
      miniScansPerTargetPerDay: data.MINI_SCANS_PER_TARGET_PER_DAY,
      miniScansPerDay: data.MINI_SCANS_PER_DAY,
      unlockAttemptsPerAuditPer10Min: data.UNLOCK_ATTEMPTS_PER_10_MIN,
      checkoutsPerIpPerHour: data.CHECKOUTS_PER_IP_PER_HOUR,
    },
    verification: {
      tokenTtlHours: data.VERIFICATION_TTL_HOURS,
      txtPrefix: '_vigilforwhat',
      wellKnownPath: '/.well-known/vigilforwhat-verification.txt',
    },
    signingSecret: data.CREDIT_TOKEN_SECRET ?? 'local-development-only',
    stripe: {
      secretKey: data.STRIPE_SECRET_KEY,
      webhookSecret: data.STRIPE_WEBHOOK_SECRET,
      automaticTax: data.STRIPE_AUTOMATIC_TAX,
      invoiceCreation: data.STRIPE_INVOICE_CREATION,
    },
    email: {
      resendApiKey: data.RESEND_API_KEY,
      from: data.EMAIL_FROM ?? 'VigilForWhat <no-reply@vigilforwhat.example>',
    },
    captcha: {
      provider: captchaEnabled ? 'turnstile' : data.NODE_ENV === 'production' ? 'disabled' : 'local',
      turnstileSiteKey: data.TURNSTILE_SITE_KEY,
      turnstileSecretKey: data.TURNSTILE_SECRET_KEY,
    },
    adminOverrideToken: data.ADMIN_OVERRIDE_TOKEN,
    trustProxy: data.TRUST_PROXY,
    logLevel: data.LOG_LEVEL,
    jobTimeoutMs: data.JOB_TIMEOUT_MS,
  };
}
