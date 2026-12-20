import { describe, expect, it } from 'vitest';
import {
  CircuitBreaker,
  HostRateLimiter,
  QuotaTracker,
  SlidingWindowLimiter,
  TtlCache,
  withRetry,
} from '../src';

function fakeClock(start = 0) {
  let now = start;
  const sleeps: number[] = [];
  return {
    now: () => now,
    sleep: async (ms: number) => {
      sleeps.push(ms);
      now += ms;
    },
    advance: (ms: number) => {
      now += ms;
    },
    sleeps,
  };
}

describe('HostRateLimiter', () => {
  it('waits the remaining interval per host and does not delay other hosts', async () => {
    const clock = fakeClock();
    const limiter = new HostRateLimiter({ minIntervalMs: 1000, now: clock.now, sleep: clock.sleep });
    await limiter.acquire('a.example');
    clock.advance(200);
    await limiter.acquire('a.example');
    expect(clock.sleeps).toEqual([800]);
    await limiter.acquire('b.example');
    expect(clock.sleeps).toEqual([800]);
    await limiter.acquire('a.example');
    expect(clock.sleeps).toEqual([800, 1000]);
  });
});

describe('QuotaTracker', () => {
  it('tracks a fixed budget', () => {
    const quota = new QuotaTracker(2);
    expect(quota.tryConsume()).toBe(true);
    expect(quota.tryConsume()).toBe(true);
    expect(quota.tryConsume()).toBe(false);
    expect(quota.usage).toBe(2);
    expect(quota.remaining).toBe(0);
  });
});

describe('CircuitBreaker', () => {
  it('opens after the failure threshold, allows a probe after cooldown and resets on success', () => {
    let now = 0;
    const breaker = new CircuitBreaker({ failureThreshold: 2, cooldownMs: 1000, now: () => now });
    breaker.recordFailure('h');
    expect(breaker.canRequest('h')).toBe(true);
    breaker.recordFailure('h');
    expect(breaker.isOpen('h')).toBe(true);
    expect(breaker.canRequest('h')).toBe(false);
    now = 1000;
    expect(breaker.isOpen('h')).toBe(false);
    expect(breaker.canRequest('h')).toBe(true);
    breaker.recordSuccess('h');
    expect(breaker.isOpen('h')).toBe(false);
    expect(breaker.canRequest('h')).toBe(true);
  });
});

describe('SlidingWindowLimiter', () => {
  it('limits requests inside a moving window and reports retry time', () => {
    let now = 0;
    const limiter = new SlidingWindowLimiter({ limit: 2, windowMs: 1000, now: () => now });
    expect(limiter.check('ip').allowed).toBe(true);
    expect(limiter.check('ip').allowed).toBe(true);
    const blocked = limiter.check('ip');
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterSeconds).toBe(1);
    now = 1001;
    expect(limiter.check('ip').allowed).toBe(true);
    expect(limiter.check('other-ip').allowed).toBe(true);
  });
});

describe('withRetry', () => {
  it('retries with exponential backoff and returns the result', async () => {
    const delays: number[] = [];
    let calls = 0;
    const result = await withRetry(
      async () => {
        calls += 1;
        if (calls < 3) throw new Error('temporary');
        return 'ok';
      },
      {
        attempts: 3,
        baseDelayMs: 100,
        maxDelayMs: 1000,
        random: () => 1,
        sleep: async (ms) => {
          delays.push(ms);
        },
      },
    );
    expect(result).toBe('ok');
    expect(calls).toBe(3);
    expect(delays).toEqual([100, 200]);
  });

  it('stops when shouldRetry returns false', async () => {
    let calls = 0;
    await expect(
      withRetry(
        async () => {
          calls += 1;
          throw new Error('permanent');
        },
        { attempts: 4, shouldRetry: () => false, sleep: async () => undefined },
      ),
    ).rejects.toThrow('permanent');
    expect(calls).toBe(1);
  });
});

describe('TtlCache', () => {
  it('caches values until expiry and de-duplicates loads', async () => {
    let now = 0;
    const cache = new TtlCache<number>({ now: () => now });
    let loads = 0;
    const loader = async () => {
      loads += 1;
      return 42;
    };
    const [a, b] = await Promise.all([cache.getOrLoad('k', 100, loader), cache.getOrLoad('k', 100, loader)]);
    expect([a, b]).toEqual([42, 42]);
    expect(loads).toBe(1);
    expect(cache.get('k')).toBe(42);
    now = 101;
    expect(cache.get('k')).toBeUndefined();
  });
});
