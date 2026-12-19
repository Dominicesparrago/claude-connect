export interface RateLimitDecision {
  allowed: boolean;
  retryAfterSec?: number;
}

interface Bucket {
  tokens: number;
  updatedAt: number;
}

interface FailureState {
  count: number;
  windowStart: number;
  blockedUntil?: number;
}

export class RequestRateLimiter {
  private readonly capacity: number;
  private readonly refillPerMs: number;
  private readonly authFailLimit: number;
  private readonly authFailWindowMs: number;
  private readonly buckets = new Map<string, Bucket>();
  private readonly failures = new Map<string, FailureState>();

  constructor(options: { rateLimitPerMin: number; authFailLimit: number; authFailWindowSec: number }) {
    this.capacity = Math.max(1, options.rateLimitPerMin);
    this.refillPerMs = this.capacity / 60_000;
    this.authFailLimit = Math.max(1, options.authFailLimit);
    this.authFailWindowMs = Math.max(1, options.authFailWindowSec) * 1000;
  }

  private prune(now: number): void {
    if (this.buckets.size > 10_000) {
      for (const [key, bucket] of this.buckets) {
        if (now - bucket.updatedAt > 10 * 60_000) this.buckets.delete(key);
      }
    }
    if (this.failures.size > 10_000) {
      for (const [key, state] of this.failures) {
        const blocked = state.blockedUntil !== undefined && state.blockedUntil > now;
        if (!blocked && now - state.windowStart > this.authFailWindowMs * 2) this.failures.delete(key);
      }
    }
  }

  checkRequest(ip: string): RateLimitDecision {
    const now = Date.now();
    this.prune(now);
    let bucket = this.buckets.get(ip);
    if (!bucket) {
      bucket = { tokens: this.capacity, updatedAt: now };
      this.buckets.set(ip, bucket);
    }
    const elapsed = Math.max(0, now - bucket.updatedAt);
    bucket.tokens = Math.min(this.capacity, bucket.tokens + elapsed * this.refillPerMs);
    bucket.updatedAt = now;
    if (bucket.tokens < 1) {
      const deficit = 1 - bucket.tokens;
      return { allowed: false, retryAfterSec: Math.max(1, Math.ceil(deficit / this.refillPerMs / 1000)) };
    }
    bucket.tokens -= 1;
    return { allowed: true };
  }

  checkAuthBlocked(ip: string): RateLimitDecision {
    const now = Date.now();
    const state = this.failures.get(ip);
    if (!state) return { allowed: true };
    if (state.blockedUntil !== undefined) {
      if (state.blockedUntil > now) {
        return { allowed: false, retryAfterSec: Math.max(1, Math.ceil((state.blockedUntil - now) / 1000)) };
      }
      this.failures.delete(ip);
      return { allowed: true };
    }
    if (now - state.windowStart > this.authFailWindowMs) {
      this.failures.delete(ip);
      return { allowed: true };
    }
    return { allowed: true };
  }

  recordAuthFailure(ip: string): void {
    const now = Date.now();
    let state = this.failures.get(ip);
    if (!state || now - state.windowStart > this.authFailWindowMs) {
      state = { count: 0, windowStart: now };
      this.failures.set(ip, state);
    }
    state.count += 1;
    if (state.count >= this.authFailLimit) {
      state.blockedUntil = state.windowStart + this.authFailWindowMs;
    }
  }
}
