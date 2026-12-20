import { describe, expect, it, vi } from 'vitest';
import {
  SafeFetchError,
  createPinnedLookup,
  safeFetch,
  validateOutboundTarget,
  type ResolvedAddress,
  type SafeFetchTransport,
  type TransportResponse,
} from '../src';

const userAgent = 'VigilForWhat-Test/0.1 (+https://vigilforwhat.example/contact)';
const publicIp: ResolvedAddress = { address: '93.184.216.34', family: 4 };

function resolverFor(map: Record<string, ResolvedAddress[]>) {
  return async (hostname: string): Promise<ResolvedAddress[]> => {
    const found = map[hostname.toLowerCase()];
    if (!found) throw Object.assign(new Error('not found'), { code: 'ENOTFOUND' });
    return found;
  };
}

function fakeResponse(
  statusCode: number,
  headers: Record<string, string> = {},
  chunks: string[] = [],
): TransportResponse {
  return {
    statusCode,
    statusText: statusCode === 200 ? 'OK' : 'Found',
    headers,
    body: {
      async *[Symbol.asyncIterator]() {
        for (const chunk of chunks) yield Buffer.from(chunk, 'utf8');
      },
      async dump() {
        return undefined;
      },
    },
  };
}

describe('validateOutboundTarget', () => {
  it('blocks localhost, private literals, metadata endpoints and non-standard ports', async () => {
    await expect(validateOutboundTarget('http://127.0.0.1/', {})).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });
    await expect(validateOutboundTarget('http://[::1]/', {})).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });
    await expect(validateOutboundTarget('http://169.254.169.254/latest/meta-data/', {})).rejects.toMatchObject({
      code: 'SSRF_BLOCKED',
    });
    await expect(validateOutboundTarget('http://168.63.129.16/', {})).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });
    await expect(validateOutboundTarget('http://localhost/', {})).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });
    await expect(validateOutboundTarget('http://example.com:8080/', {})).rejects.toMatchObject({ code: 'PORT_NOT_ALLOWED' });
    await expect(validateOutboundTarget('ftp://example.com/', {})).rejects.toMatchObject({ code: 'UNSUPPORTED_SCHEME' });
    await expect(validateOutboundTarget('http://user:pass@example.com/', {})).rejects.toMatchObject({
      code: 'CREDENTIALS_NOT_ALLOWED',
    });
  });

  it('rejects names that resolve to private addresses, including mixed answers', async () => {
    const resolver = resolverFor({
      'internal.example': [{ address: '10.1.2.3', family: 4 }],
      'mixed.example': [{ address: '93.184.216.34', family: 4 }, { address: '192.168.0.5', family: 4 }],
      'public.example': [publicIp],
      'public6.example': [{ address: '2606:4700:4700::1111', family: 6 }],
    });
    await expect(validateOutboundTarget('https://internal.example/', { resolver })).rejects.toMatchObject({
      code: 'SSRF_BLOCKED',
    });
    await expect(validateOutboundTarget('https://mixed.example/', { resolver })).rejects.toMatchObject({
      code: 'SSRF_BLOCKED',
    });
    await expect(validateOutboundTarget('https://missing.example/', { resolver })).rejects.toMatchObject({
      code: 'DNS_FAILED',
    });
    const target = await validateOutboundTarget('https://public.example/some/path#fragment', { resolver });
    expect(target.url.toString()).toBe('https://public.example/some/path');
    expect(target.addresses).toEqual([publicIp]);
  });
});

describe('createPinnedLookup', () => {
  it('returns only the validated address and ignores the hostname', () => {
    const lookup = createPinnedLookup([publicIp]);
    const single = vi.fn();
    lookup('rebind.example', { family: 0, all: false }, single);
    expect(single).toHaveBeenCalledWith(null, '93.184.216.34', 4);

    const many = vi.fn();
    lookup('rebind.example', { family: 0, all: true }, many);
    expect(many).toHaveBeenCalledWith(null, [{ address: '93.184.216.34', family: 4 }]);
  });
});

describe('safeFetch', () => {
  it('pins the resolved address and returns status, headers and body', async () => {
    const resolver = resolverFor({ 'public.example': [publicIp] });
    let seenDispatcher: unknown;
    const transport: SafeFetchTransport = async (url, init) => {
      seenDispatcher = init.dispatcher;
      expect(url.toString()).toBe('https://public.example/');
      expect((init.headers as Record<string, string>)['user-agent']).toBe(userAgent);
      return fakeResponse(200, { 'content-type': 'text/plain', 'x-test': 'yes' }, ['hello ', 'world']);
    };
    const response = await safeFetch('https://public.example/', { userAgent, resolver, transport });
    expect(seenDispatcher).toBeDefined();
    expect(response.status).toBe(200);
    expect(response.headers['x-test']).toBe('yes');
    expect(response.body.toString('utf8')).toBe('hello world');
    expect(response.redirectChain).toEqual(['https://public.example/']);
    expect(response.truncated).toBe(false);
  });

  it('blocks a redirect to a private address before the second request', async () => {
    const resolver = resolverFor({
      'public.example': [publicIp],
      'private.example': [{ address: '10.0.0.8', family: 4 }],
    });
    const seen: string[] = [];
    const transport: SafeFetchTransport = async (url) => {
      seen.push(url.toString());
      return fakeResponse(302, { location: 'http://private.example/secret' });
    };
    await expect(safeFetch('http://public.example/', { userAgent, resolver, transport })).rejects.toMatchObject({
      code: 'SSRF_BLOCKED',
    });
    expect(seen).toEqual(['http://public.example/']);
  });

  it('blocks a redirect to a cloud metadata address and to a disallowed scheme', async () => {
    const resolver = resolverFor({ 'public.example': [publicIp] });
    let calls = 0;
    const toMetadata: SafeFetchTransport = async () => {
      calls += 1;
      return fakeResponse(301, { location: 'http://169.254.169.254/latest/meta-data/' });
    };
    await expect(safeFetch('https://public.example/', { userAgent, resolver, transport: toMetadata })).rejects.toMatchObject({
      code: 'SSRF_BLOCKED',
    });
    expect(calls).toBe(1);

    const toFile: SafeFetchTransport = async () => fakeResponse(302, { location: 'file:///etc/passwd' });
    await expect(safeFetch('https://public.example/', { userAgent, resolver, transport: toFile })).rejects.toMatchObject({
      code: 'REDIRECT_NOT_ALLOWED',
    });
  });

  it('follows relative public redirects and enforces the redirect limit', async () => {
    const resolver = resolverFor({ 'public.example': [publicIp] });
    const seen: string[] = [];
    const transport: SafeFetchTransport = async (url) => {
      seen.push(url.toString());
      if (seen.length === 1) return fakeResponse(302, { location: '/final' });
      return fakeResponse(200, {}, ['final body']);
    };
    const response = await safeFetch('https://public.example/start', { userAgent, resolver, transport });
    expect(response.url).toBe('https://public.example/final');
    expect(response.redirectChain).toEqual(['https://public.example/start', 'https://public.example/final']);
    expect(response.body.toString('utf8')).toBe('final body');

    let loopCalls = 0;
    const looping: SafeFetchTransport = async () => {
      loopCalls += 1;
      return fakeResponse(302, { location: '/again' });
    };
    await expect(
      safeFetch('https://public.example/loop', { userAgent, resolver, transport: looping, maxRedirects: 2 }),
    ).rejects.toMatchObject({ code: 'TOO_MANY_REDIRECTS' });
    expect(loopCalls).toBe(3);
  });

  it('truncates large bodies and enforces the request quota', async () => {
    const resolver = resolverFor({ 'public.example': [publicIp] });
    const transport: SafeFetchTransport = async () => fakeResponse(200, {}, ['abcdefghijklmnopqrstuvwxyz']);
    const response = await safeFetch('https://public.example/', { userAgent, resolver, transport, maxBytes: 10 });
    expect(response.body.toString('utf8')).toBe('abcdefghij');
    expect(response.truncated).toBe(true);

    const quota = { tryConsume: vi.fn(() => false) };
    await expect(
      safeFetch('https://public.example/', { userAgent, resolver, transport, quota: quota as never }),
    ).rejects.toMatchObject({ code: 'BUDGET_EXCEEDED' });
  });

  it('fails closed on unknown hostnames', async () => {
    const response = safeFetch('https://does-not-resolve.example/', { userAgent, resolver: resolverFor({}) });
    await expect(response).rejects.toBeInstanceOf(SafeFetchError);
    await expect(response).rejects.toMatchObject({ code: 'DNS_FAILED' });
  });
});
