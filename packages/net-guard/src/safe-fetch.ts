import { lookup as dnsLookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { brotliDecompressSync, gunzipSync, inflateSync } from 'node:zlib';
import { Agent, buildConnector, request } from 'undici';
import { classifyAddress } from './ip';
import type { CircuitBreaker, HostRateLimiter, QuotaTracker } from './rate-limit';

export interface ResolvedAddress {
  address: string;
  family: 4 | 6;
}

export type ResolveFn = (hostname: string) => Promise<ResolvedAddress[]>;

export type SafeFetchErrorCode =
  | 'INVALID_URL'
  | 'UNSUPPORTED_SCHEME'
  | 'CREDENTIALS_NOT_ALLOWED'
  | 'PORT_NOT_ALLOWED'
  | 'SSRF_BLOCKED'
  | 'DNS_FAILED'
  | 'TOO_MANY_REDIRECTS'
  | 'REDIRECT_NOT_ALLOWED'
  | 'BUDGET_EXCEEDED'
  | 'CIRCUIT_OPEN'
  | 'UNAVAILABLE'
  | 'TIMEOUT';

export class SafeFetchError extends Error {
  constructor(
    message: string,
    public readonly code: SafeFetchErrorCode,
  ) {
    super(message);
    this.name = 'SafeFetchError';
  }
}

export interface HttpResponse {
  status: number;
  statusText: string;
  headers: Record<string, string>;
  body: Buffer;
  url: string;
  redirectChain: string[];
  truncated: boolean;
  elapsedMs: number;
}

export interface TransportResponse {
  statusCode: number;
  statusText?: string;
  headers: Record<string, string | string[] | undefined>;
  body: {
    [Symbol.asyncIterator](): AsyncIterator<unknown>;
    dump(): Promise<void>;
  };
}

/** Test seam. In production the default transport is undici request(). */
export type SafeFetchTransport = (url: URL, init: Record<string, unknown>) => Promise<TransportResponse>;

export interface SafeFetchOptions {
  method?: 'GET' | 'HEAD';
  headers?: Record<string, string>;
  userAgent: string;
  timeoutMs?: number;
  maxBytes?: number;
  maxRedirects?: number;
  allowedPorts?: number[];
  resolver?: ResolveFn;
  rateLimiter?: HostRateLimiter;
  circuitBreaker?: CircuitBreaker;
  quota?: QuotaTracker;
  transport?: SafeFetchTransport;
}

const DEFAULT_TIMEOUT_MS = 8000;
const DEFAULT_MAX_BYTES = 512 * 1024;
const DEFAULT_MAX_REDIRECTS = 5;
const DEFAULT_PORTS = [80, 443];
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

async function defaultResolve(hostname: string): Promise<ResolvedAddress[]> {
  const results = await dnsLookup(hostname, { all: true, verbatim: true });
  return results
    .filter((entry): entry is { address: string; family: 4 | 6 } => entry.family === 4 || entry.family === 6)
    .map((entry) => ({ address: entry.address, family: entry.family }));
}

export interface ValidatedTarget {
  url: URL;
  addresses: ResolvedAddress[];
}

/** Validates one URL (including every redirect hop) before any connection is attempted. */
export async function validateOutboundTarget(
  rawUrl: string,
  options: Pick<SafeFetchOptions, 'resolver'>,
  allowedPorts: number[] = DEFAULT_PORTS,
): Promise<ValidatedTarget> {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new SafeFetchError('The URL is not valid.', 'INVALID_URL');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new SafeFetchError('Only http and https URLs are allowed.', 'UNSUPPORTED_SCHEME');
  }
  if (url.username || url.password) {
    throw new SafeFetchError('URLs with credentials are not allowed.', 'CREDENTIALS_NOT_ALLOWED');
  }
  const effectivePort = url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80;
  if (!allowedPorts.includes(effectivePort)) {
    throw new SafeFetchError(`Port ${effectivePort} is not allowed.`, 'PORT_NOT_ALLOWED');
  }
  url.hash = '';

  const hostname = url.hostname.startsWith('[') && url.hostname.endsWith(']') ? url.hostname.slice(1, -1) : url.hostname;
  if (!hostname) throw new SafeFetchError('The URL has no host.', 'INVALID_URL');
  const lowerHost = hostname.toLowerCase();
  if (lowerHost === 'localhost' || lowerHost.endsWith('.localhost')) {
    throw new SafeFetchError('Localhost is not allowed.', 'SSRF_BLOCKED');
  }

  let addresses: ResolvedAddress[];
  if (isIP(hostname)) {
    const family = isIP(hostname) as 4 | 6;
    addresses = [{ address: hostname, family }];
  } else {
    try {
      addresses = await (options.resolver ?? defaultResolve)(hostname);
    } catch {
      throw new SafeFetchError('The host name could not be resolved.', 'DNS_FAILED');
    }
  }
  if (!addresses || addresses.length === 0) throw new SafeFetchError('The host name has no addresses.', 'DNS_FAILED');

  // Every resolved address must be public. Mixed public/private answers are rejected.
  const validated: ResolvedAddress[] = [];
  for (const entry of addresses) {
    const classification = classifyAddress(entry.address);
    if (classification.blocked) {
      throw new SafeFetchError(`Outbound request blocked: ${classification.reason ?? 'non-public address'}.`, 'SSRF_BLOCKED');
    }
    if (classification.family === 'ipv4') validated.push({ address: entry.address, family: 4 });
    else if (classification.family === 'ipv6') validated.push({ address: entry.address, family: 6 });
  }
  if (validated.length === 0) throw new SafeFetchError('No usable public address was found.', 'DNS_FAILED');
  return { url, addresses: validated };
}

/** Builds a socket lookup that returns only pre-validated addresses. DNS is never consulted again. */
export function createPinnedLookup(addresses: ResolvedAddress[]) {
  return (
    _hostname: string,
    lookupOptions: unknown,
    callback: (error: NodeJS.ErrnoException | null, address: unknown, family?: number) => void,
  ) => {
    try {
      const optionsObject = typeof lookupOptions === 'object' && lookupOptions !== null ? (lookupOptions as Record<string, unknown>) : {};
      const requestedFamily = typeof lookupOptions === 'number' ? lookupOptions : Number(optionsObject.family ?? 0);
      const wantAll = optionsObject.all === true;
      const matching = requestedFamily === 4 || requestedFamily === 6 ? addresses.filter((a) => a.family === requestedFamily) : addresses;
      const candidates = matching.length > 0 ? matching : addresses;
      if (candidates.length === 0) {
        callback(Object.assign(new Error('No pinned address available'), { code: 'ENOTFOUND' }), null);
        return;
      }
      if (wantAll) callback(null, candidates.map((entry) => ({ address: entry.address, family: entry.family })));
      else callback(null, candidates[0]!.address, candidates[0]!.family);
    } catch (error) {
      callback(error as NodeJS.ErrnoException, null);
    }
  };
}

function buildPinnedConnector(addresses: ResolvedAddress[], timeoutMs: number): ReturnType<typeof buildConnector> {
  return buildConnector({ timeout: timeoutMs, lookup: createPinnedLookup(addresses) as never });
}

function headerRecord(headers: Record<string, string | string[] | undefined>): Record<string, string> {
  const output: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (value === undefined) continue;
    output[key.toLowerCase()] = Array.isArray(value) ? value.join(', ') : value;
  }
  return output;
}

function decodeBody(raw: Buffer, encodingHeader: string | undefined, maxBytes: number): { body: Buffer; truncated: boolean } {
  const encoding = (encodingHeader ?? 'identity').trim().toLowerCase();
  if (!encoding || encoding === 'identity') return { body: raw, truncated: false };
  try {
    if (encoding === 'gzip' || encoding === 'x-gzip') return { body: gunzipSync(raw, { maxOutputLength: maxBytes }), truncated: false };
    if (encoding === 'deflate') return { body: inflateSync(raw, { maxOutputLength: maxBytes }), truncated: false };
    if (encoding === 'br') return { body: brotliDecompressSync(raw, { maxOutputLength: maxBytes }), truncated: false };
    return { body: raw, truncated: true };
  } catch {
    // The decoded body exceeds the limit or is malformed. Return what we received and mark it truncated.
    return { body: raw, truncated: true };
  }
}

/**
 * The only HTTP client used for target and third-party fetches.
 * It resolves DNS once, rejects non-public addresses, and pins the validated IP for the connection.
 * Redirects are followed manually; each hop goes through the same checks.
 */
export async function safeFetch(rawUrl: string, options: SafeFetchOptions): Promise<HttpResponse> {
  const method = options.method ?? 'GET';
  if (method !== 'GET' && method !== 'HEAD') throw new SafeFetchError('Only GET and HEAD are allowed.', 'INVALID_URL');
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  const maxRedirects = options.maxRedirects ?? DEFAULT_MAX_REDIRECTS;
  const allowedPorts = options.allowedPorts ?? DEFAULT_PORTS;
  const startedAt = Date.now();
  const redirectChain: string[] = [];
  let currentUrl = rawUrl;

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const target = await validateOutboundTarget(currentUrl, options, allowedPorts);
    const hostKey = target.url.hostname.toLowerCase();
    redirectChain.push(target.url.toString());

    if (options.circuitBreaker && !options.circuitBreaker.canRequest(hostKey)) {
      throw new SafeFetchError('The circuit breaker is open for this host.', 'CIRCUIT_OPEN');
    }
    if (options.quota && !options.quota.tryConsume(1)) {
      throw new SafeFetchError('The outbound request budget for this audit is exhausted.', 'BUDGET_EXCEEDED');
    }
    if (options.rateLimiter) await options.rateLimiter.acquire(hostKey);

    const connector = buildPinnedConnector(target.addresses, timeoutMs);
    const agent = new Agent({ connect: connector, headersTimeout: timeoutMs, bodyTimeout: timeoutMs });

    const transport: SafeFetchTransport =
      options.transport ??
      ((url, init) => request(url, init as Parameters<typeof request>[1]) as unknown as Promise<TransportResponse>);
    let response: TransportResponse;
    try {
      response = await transport(target.url, {
        method,
        dispatcher: agent,
        maxRedirections: 0,
        headers: {
          'user-agent': options.userAgent,
          accept: 'text/html,application/xhtml+xml,application/json,text/plain;q=0.8,*/*;q=0.5',
          'accept-encoding': 'gzip, deflate, br, identity',
          ...options.headers,
        },
        headersTimeout: timeoutMs,
        bodyTimeout: timeoutMs,
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (error) {
      options.circuitBreaker?.recordFailure(hostKey);
      await agent.destroy().catch(() => undefined);
      const name = (error as Error).name;
      const code = (error as { code?: string }).code;
      if (name === 'TimeoutError' || name === 'AbortError' || code === 'UND_ERR_HEADERS_TIMEOUT' || code === 'UND_ERR_CONNECT_TIMEOUT' || code === 'UND_ERR_BODY_TIMEOUT') {
        throw new SafeFetchError('The request timed out.', 'TIMEOUT');
      }
      throw new SafeFetchError('The host could not be reached.', 'UNAVAILABLE');
    }

    const headers = headerRecord(response.headers as Record<string, string | string[] | undefined>);

    if (REDIRECT_STATUSES.has(response.statusCode) && headers.location) {
      await response.body.dump().catch(() => undefined);
      await agent.close().catch(() => undefined);
      if (hop === maxRedirects) throw new SafeFetchError('Too many redirects.', 'TOO_MANY_REDIRECTS');
      let next: URL;
      try {
        next = new URL(headers.location, target.url);
      } catch {
        throw new SafeFetchError('The redirect target is not valid.', 'REDIRECT_NOT_ALLOWED');
      }
      if (next.protocol !== 'http:' && next.protocol !== 'https:') {
        throw new SafeFetchError('The redirect target uses a disallowed scheme.', 'REDIRECT_NOT_ALLOWED');
      }
      currentUrl = next.toString();
      continue;
    }

    const chunks: Buffer[] = [];
    let total = 0;
    let truncated = false;
    if (method !== 'HEAD') {
      try {
        for await (const chunk of response.body) {
          const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array);
          if (total + buffer.length > maxBytes) {
            chunks.push(buffer.subarray(0, Math.max(0, maxBytes - total)));
            total = maxBytes;
            truncated = true;
            break;
          }
          chunks.push(buffer);
          total += buffer.length;
        }
      } catch (error) {
        options.circuitBreaker?.recordFailure(hostKey);
        await agent.destroy().catch(() => undefined);
        const name = (error as Error).name;
        if (name === 'TimeoutError' || name === 'AbortError' || (error as { code?: string }).code === 'UND_ERR_BODY_TIMEOUT') {
          throw new SafeFetchError('The response body timed out.', 'TIMEOUT');
        }
        throw new SafeFetchError('The response body could not be read.', 'UNAVAILABLE');
      }
    }

    if (response.statusCode >= 500) options.circuitBreaker?.recordFailure(hostKey);
    else options.circuitBreaker?.recordSuccess(hostKey);
    await agent.close().catch(() => undefined);

    const decoded = method === 'HEAD' ? { body: Buffer.alloc(0), truncated } : decodeBody(Buffer.concat(chunks), headers['content-encoding'], maxBytes);
    return {
      status: response.statusCode,
      statusText: response.statusText ?? '',
      headers,
      body: decoded.body,
      url: target.url.toString(),
      redirectChain,
      truncated: truncated || decoded.truncated,
      elapsedMs: Date.now() - startedAt,
    };
  }

  throw new SafeFetchError('Too many redirects.', 'TOO_MANY_REDIRECTS');
}
