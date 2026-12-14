// A tiny in-memory, fixed-window rate limiter (POC: one process, lost on restart).
// Production would keep the counters somewhere shared, e.g. Redis, so that
// every instance behind the load balancer counts together.
//
//   const limiter = createRateLimiter({ limit: 10, windowMs: 60_000 });
//   const r = limiter.hit('ip:1.2.3.4');   // counts one request for this key
//   if (!r.allowed) -> 429, Retry-After: r.retryAfterSeconds
//
// Fixed window: each key gets `limit` hits per window, and the window starts
// at the key's first hit. (Simple; a burst at a window edge can reach 2x.)

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterSeconds: number; // 0 when allowed
}

export interface RateLimiter {
  hit(key: string): RateLimitResult;
  /** Would the next hit be allowed? Does not count. */
  peek(key: string): RateLimitResult;
}

export function createRateLimiter(opts: { limit: number; windowMs: number; now?: () => number }): RateLimiter {
  const now = opts.now ?? Date.now;
  const windows = new Map<string, { count: number; resetAt: number }>();

  function current(key: string) {
    const t = now();
    let w = windows.get(key);
    if (!w || w.resetAt <= t) {
      w = { count: 0, resetAt: t + opts.windowMs };
      windows.set(key, w);
      if (windows.size > 10_000) sweep(t); // keep memory bounded
    }
    return { w, t };
  }

  function result({ w, t }: { w: { count: number; resetAt: number }; t: number }, counted: number): RateLimitResult {
    const allowed = counted <= opts.limit;
    return {
      allowed,
      remaining: Math.max(0, opts.limit - counted),
      retryAfterSeconds: allowed ? 0 : Math.ceil((w.resetAt - t) / 1000),
    };
  }

  function sweep(t: number) {
    for (const [key, w] of windows) if (w.resetAt <= t) windows.delete(key);
  }

  return {
    hit(key) {
      const c = current(key);
      c.w.count++;
      return result(c, c.w.count);
    },
    peek(key) {
      const c = current(key);
      return result(c, c.w.count + 1);
    },
  };
}
