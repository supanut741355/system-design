// Where order-service gets auth-server's PUBLIC keys (DESIGN.md §6.5).
//
// jose's createRemoteJWKSet does the normal work:
//   - fetches /.well-known/jwks.json on first use and caches it
//   - refetches when the cache is older than cacheMaxAge
//   - refetches early when a token names a kid it doesn't know (a new signing
//     key), at most once per cooldown, so junk kids can't make us hammer auth-server
//
// What it does NOT do: when a refetch FAILS (auth-server down), every
// verification fails too, even though we still hold perfectly good keys.
// So createKeyResolver adds a "last known good keys" fallback:
//
//   auth-server down, cache warm  -> keep verifying with the last keys (log a warning)
//   auth-server down, cache cold  -> JwksUnavailableError (route answers 503: we
//                                    can't tell a good token from a bad one)
//   unknown kid while it's down   -> no matching key -> 401, as usual
//
// Same choice as the revocation feed (DESIGN.md §8.4): serve with slightly
// stale data rather than fail every request.
import { createLocalJWKSet, createRemoteJWKSet, customFetch, errors, type JWTVerifyGetKey } from 'jose';

export class JwksUnavailableError extends Error {
  constructor(cause: unknown) {
    super('The JWKS could not be fetched and no keys are cached', { cause });
    this.name = 'JwksUnavailableError';
  }
}

export interface KeyResolver {
  getKey: JWTVerifyGetKey;
  /** Fetch now (startup warm-up). Never throws; says what happened. */
  warmUp(): Promise<string>;
}

export interface KeyResolverOptions {
  url: string;
  cacheMaxAgeMs: number;
  cooldownMs?: number; // min time between refetches for unknown kids (default 30 s)
  timeoutMs?: number; // per fetch (default 3 s)
  retryAfterFailureMs?: number; // after a failed fetch, skip auth-server this long (default 10 s)
  fetch?: typeof fetch; // tests only
}

export function createKeyResolver(opts: KeyResolverOptions): KeyResolver {
  const remote = createRemoteJWKSet(new URL(opts.url), {
    cacheMaxAge: opts.cacheMaxAgeMs,
    cooldownDuration: opts.cooldownMs ?? 30_000,
    timeoutDuration: opts.timeoutMs ?? 3_000,
    ...(opts.fetch && { [customFetch]: opts.fetch }),
  });
  const retryAfterFailureMs = opts.retryAfterFailureMs ?? 10_000;
  let lastFailureAt = Number.NEGATIVE_INFINITY;

  // A local key set built from the last JWKS that remote fetched successfully.
  let fallback: { json: string; keys: JWTVerifyGetKey } | undefined;
  function lastKnownKeys(): JWTVerifyGetKey | undefined {
    const jwks = remote.jwks();
    if (!jwks) return undefined;
    const json = JSON.stringify(jwks);
    if (fallback?.json !== json) fallback = { json, keys: createLocalJWKSet(jwks) };
    return fallback.keys;
  }

  const getKey: JWTVerifyGetKey = async (header, token) => {
    const lastKnown = lastKnownKeys();
    // auth-server failed a moment ago: don't make every request wait on it again
    if (lastKnown && Date.now() - lastFailureAt < retryAfterFailureMs) {
      return lastKnown(header, token);
    }
    try {
      return await remote(header, token);
    } catch (err) {
      if (!isFetchFailure(err)) throw err; // e.g. no key with that kid: a real answer, not an outage
      lastFailureAt = Date.now();
      if (!lastKnown) throw new JwksUnavailableError(err);
      console.warn(`[jwks] refresh failed (${describe(err)}); verifying with the last known keys`);
      return lastKnown(header, token);
    }
  };

  async function warmUp(): Promise<string> {
    try {
      await remote.reload();
      const kids = (remote.jwks()?.keys ?? []).map((k) => k.kid ?? '?');
      return `loaded ${kids.length} key(s) from ${opts.url}: ${kids.join(', ')}`;
    } catch (err) {
      return `could not load ${opts.url} yet (${describe(err)}); will retry on the first request`;
    }
  }

  return { getKey, warmUp };
}

/** Network error, timeout, non-200, or not a JWKS: auth-server is unreachable or broken. */
function isFetchFailure(err: unknown): boolean {
  return (
    err instanceof TypeError || // fetch() itself: connection refused, DNS, reset...
    err instanceof errors.JWKSTimeout ||
    err instanceof errors.JWKSInvalid ||
    (err instanceof errors.JOSEError && err.code === 'ERR_JOSE_GENERIC') // non-200, bad JSON
  );
}

// fetch's TypeError hides the real reason in `cause`. For "localhost" (both ::1
// and 127.0.0.1 tried) that cause is an AggregateError with an EMPTY message.
function describe(err: unknown): string {
  if (err instanceof AggregateError) return err.errors.map(describe).join('; ');
  if (err instanceof Error) {
    const cause = err.cause === undefined ? '' : `: ${describe(err.cause)}`;
    return `${err.message || err.name}${cause}`;
  }
  return String(err);
}
