import { describe, expect, it } from 'vitest';
import { resolve } from 'node:path';
import { ConfigError, loadConfig } from '../src';

const minimal = {
  STORE_DRIVER: 'memory',
  QUEUE_DRIVER: 'memory',
  ARTIFACT_DRIVER: 'memory',
} as NodeJS.ProcessEnv;

describe('loadConfig', () => {
  it('uses safe local defaults', () => {
    const config = loadConfig({});
    expect(config.host).toBe('127.0.0.1');
    expect(config.port).toBe(3001);
    expect(config.storeDriver).toBe('json');
    expect(config.queueDriver).toBe('memory');
    expect(config.artifactDriver).toBe('local');
    expect(config.dataDir).toBe(resolve('./.data'));
    expect(config.userAgent).toContain('VigilForWhat-AuditBot/0.1');
    expect(config.userAgent).toContain(config.contactUrl);
    expect(config.outbound.perHostMinIntervalMs).toBe(1000);
    expect(config.verification.txtPrefix).toBe('_vigilforwhat');
  });

  it('derives postgres and bullmq drivers from connection strings and strips trailing slashes', () => {
    const config = loadConfig({
      DATABASE_URL: 'postgres://user:pass@db:5432/vigil',
      REDIS_URL: 'redis://redis:6379',
      WEB_ORIGIN: 'https://vigilforwhat.example/',
      OUTBOUND_PER_TARGET_MAX_HTTP_REQUESTS: '12',
      DNS_SERVERS: '1.1.1.1, 9.9.9.9',
    });
    expect(config.storeDriver).toBe('postgres');
    expect(config.queueDriver).toBe('bullmq');
    expect(config.webOrigin).toBe('https://vigilforwhat.example');
    expect(config.publicWebUrl).toBe('https://vigilforwhat.example');
    expect(config.outbound.perTargetMaxHttpRequests).toBe(12);
    expect(config.dnsServers).toEqual(['1.1.1.1', '9.9.9.9']);
  });

  it('rejects missing dependencies and invalid values', () => {
    expect(() => loadConfig({ STORE_DRIVER: 'postgres' })).toThrow(ConfigError);
    expect(() => loadConfig({ QUEUE_DRIVER: 'bullmq' })).toThrow(ConfigError);
    expect(() => loadConfig({ ARTIFACT_DRIVER: 's3' })).toThrow(ConfigError);
    expect(() => loadConfig({ ARTIFACT_DRIVER: 's3', S3_BUCKET: 'b', S3_ACCESS_KEY_ID: 'only-one' })).toThrow(ConfigError);
    expect(() => loadConfig({ PORT: 'not-a-number' })).toThrow(ConfigError);
    expect(() => loadConfig({ WEB_ORIGIN: 'not-a-url' })).toThrow(ConfigError);
    const s3 = loadConfig({
      ...minimal,
      ARTIFACT_DRIVER: 's3',
      S3_BUCKET: 'vigil-artifacts',
      S3_ACCESS_KEY_ID: 'key',
      S3_SECRET_ACCESS_KEY: 'secret',
    });
    expect(s3.s3?.bucket).toBe('vigil-artifacts');
    expect(s3.s3?.region).toBe('eu-central-1');
  });
});
