import { TtlCache } from './cache';

/** Serialises requests per host and enforces a minimum interval between them. */
export class HostRateLimiter {
  private readonly lastRequestAt = new Map<string, number>();
  private readonly tails = new Map<string, Promise<void>>();
  private readonly minIntervalMs: number;
  private readonly now: () => number;
  private readonly sleep: (ms: number) => Promise<void>;

  constructor(options: { minIntervalMs: number; now?: () => number; sleep?: (ms: number) => Promise<void> }) {
    this.minIntervalMs = Math.max(0, options.minIntervalMs);
    this.now = options.now ?? (() => Date.now());
    this.sleep = options.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
  }

  async acquire(key: string): Promise<void> {
    const previous = this.tails.get(key) ?? Promise.resolve();
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const tail = previous.then(() => gate);
    this.tails.set(key, tail);
    await previous;
    try {
      const last = this.lastRequestAt.get(key);
      if (last !== undefined) {
        const wait = last + this.minIntervalMs - this.now();
        if (wait > 0) await this.sleep(wait);
      }
      this.lastRequestAt.set(key, this.now());
    } finally {
      release();
      if (this.tails.get(key) === tail) this.tails.delete(key);
    }
  }
}

/** Counts requests against a fixed budget for one audit or session. */
export class QuotaTracker {
  private used = 0;

  constructor(readonly limit: number) {}

  tryConsume(amount = 1): boolean {
    if (this.used + amount > this.limit) return false;
    this.used += amount;
    return true;
  }

  get usage(): number {
    return this.used;
  }

  get remaining(): number {
    return Math.max(0, this.limit - this.used);
  }
}

interface CircuitState {
  failures: number;
  openedAt?: number;
}

/** Per-host circuit breaker. After repeated failures, requests fail fast during a cooldown. */
export class CircuitBreaker {
  private readonly states = new Map<string, CircuitState>();
  private readonly failureThreshold: number;
  private readonly cooldownMs: number;
  private readonly now: () => number;

  constructor(options: { failureThreshold: number; cooldownMs: number; now?: () => number }) {
    this.failureThreshold = Math.max(1, options.failureThreshold);
    this.cooldownMs = Math.max(0, options.cooldownMs);
    this.now = options.now ?? (() => Date.now());
  }

  canRequest(host: string): boolean {
    const state = this.states.get(host);
    if (!state || state.openedAt === undefined) return true;
    if (this.now() - state.openedAt >= this.cooldownMs) {
      // Half-open: allow a probe. A failure re-opens immediately; a success resets the state.
      state.openedAt = undefined;
      state.failures = this.failureThreshold - 1;
      return true;
    }
    return false;
  }

  recordSuccess(host: string): void {
    this.states.delete(host);
  }

  recordFailure(host: string): void {
    const state = this.states.get(host) ?? { failures: 0 };
    state.failures += 1;
    if (state.failures >= this.failureThreshold) state.openedAt = this.now();
    this.states.set(host, state);
  }

  isOpen(host: string): boolean {
    const state = this.states.get(host);
    return Boolean(state && state.openedAt !== undefined && this.now() - state.openedAt < this.cooldownMs);
  }
}

/** Sliding-window counter for inbound API limits. */
export class SlidingWindowLimiter {
  private readonly buckets = new Map<string, number[]>();

  constructor(private readonly options: { limit: number; windowMs: number; now?: () => number }) {}

  check(key: string): { allowed: boolean; remaining: number; retryAfterSeconds: number } {
    const now = (this.options.now ?? Date.now)();
    const windowStart = now - this.options.windowMs;
    const entries = (this.buckets.get(key) ?? []).filter((timestamp) => timestamp > windowStart);
    if (entries.length >= this.options.limit) {
      const oldest = entries[0] ?? now;
      this.buckets.set(key, entries);
      return {
        allowed: false,
        remaining: 0,
        retryAfterSeconds: Math.max(1, Math.ceil((oldest + this.options.windowMs - now) / 1000)),
      };
    }
    entries.push(now);
    this.buckets.set(key, entries);
    return { allowed: true, remaining: this.options.limit - entries.length, retryAfterSeconds: 0 };
  }

  reset(key?: string): void {
    if (key === undefined) this.buckets.clear();
    else this.buckets.delete(key);
  }
}

export { TtlCache };
