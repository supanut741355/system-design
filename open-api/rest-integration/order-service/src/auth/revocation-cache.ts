// The revocation check (DESIGN.md §8.4, §9 step 3).
//
// A JWT is valid until exp: nothing in it can say "ERP Sync was revoked a
// minute ago". So order-service keeps a small in-memory list from auth-server:
//
//   integration_id -> tokens_valid_after
//
// and refuses any token of that integration with  iat <= tokens_valid_after.
// Set by a revoke (step 18) and by a rotate with grace 0 (step 17). Tokens
// issued AFTER it (iat bumped past it by auth-server) are untouched.
//
// The list comes from GET /internal/v1/revocations, polled every 10 s, so a
// revocation reaches us within ~10 s. Each answer REPLACES the list: the feed
// only returns entries younger than one token lifetime, so old ones fall out
// by themselves.
//
//   feed down, list loaded   -> keep using the last list, warn once. Worst
//                               case: a token revoked meanwhile works until
//                               its exp (<= 5 min). Same choice as the JWKS.
//   feed down, never loaded  -> 503: after a restart we know NOTHING, and
//                               accepting everything would undo every recent
//                               revocation. (Same as a cold JWKS.)
//
// The per-request check is a Map lookup: no network, no DB.
import { z } from 'zod';
import { HttpProblem } from '../lib/problem.js';
import { bearerChallenge, type Integration } from './verify-token.js';

export class RevocationsUnavailableError extends Error {
  constructor() {
    super('The revocation list has not been loaded yet');
    this.name = 'RevocationsUnavailableError';
  }
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const Feed = z.object({
  window_seconds: z.number().int().positive(),
  revocations: z.array(
    z.object({
      integration_id: z.string().regex(UUID),
      tokens_valid_after: z.iso.datetime({ offset: true }),
    }),
  ),
});

export interface RevocationCacheOptions {
  url: string;
  internalKey: string;
  pollIntervalMs?: number; // default 10 s
  timeoutMs?: number; // per fetch, default 3 s
  fetch?: typeof fetch; // tests only
  log?: (message: string) => void;
}

export interface RevocationCache {
  /** true if this token must be refused. Throws RevocationsUnavailableError when no list was ever loaded. */
  isRevoked(integrationId: string, issuedAtSeconds: number): Promise<boolean>;
  /** Fetch the feed now. Never throws; a fetch already running is shared. */
  refresh(): Promise<'ok' | 'failed'>;
  /** Load now, then every pollIntervalMs until stop(). */
  start(): void;
  stop(): void;
}

export function createRevocationCache(opts: RevocationCacheOptions): RevocationCache {
  const pollIntervalMs = opts.pollIntervalMs ?? 10_000;
  const timeoutMs = opts.timeoutMs ?? 3_000;
  const doFetch = opts.fetch ?? fetch;
  const log = opts.log ?? ((m) => console.warn(m));

  let list: Map<string, number> | undefined; // integration id -> tokens_valid_after (ms); undefined = never loaded
  let loadedAt: Date | undefined;
  let failingSince: Date | undefined; // set while the feed is down (so we warn once, not every 10 s)
  let inflight: Promise<'ok' | 'failed'> | undefined;
  let timer: NodeJS.Timeout | undefined;
  let running = false;

  async function load(): Promise<'ok' | 'failed'> {
    let feed: z.infer<typeof Feed>;
    try {
      feed = await withTimeout(timeoutMs, async (signal) => {
        const res = await doFetch(opts.url, {
          headers: { 'X-Internal-Key': opts.internalKey, Accept: 'application/json' },
          signal,
        });
        if (!res.ok) {
          const hint = res.status === 401 ? ' (is INTERNAL_API_KEY the same in both .env files?)' : '';
          throw new Error(`HTTP ${res.status}${hint}`);
        }
        const parsed = Feed.safeParse(await res.json());
        if (!parsed.success) throw new Error(`unexpected body (${parsed.error.issues.map((i) => i.path.join('.')).join(', ')})`);
        return parsed.data;
      });
    } catch (err) {
      if (!failingSince) {
        failingSince = new Date();
        const keeping = list
          ? `keeping the list from ${loadedAt!.toISOString()} (${list.size} entries)`
          : 'no list yet: requests get 503 until it loads';
        log(`[revocations] feed unavailable: ${describe(err)}; ${keeping}`);
      }
      return 'failed';
    }

    const next = new Map<string, number>();
    for (const r of feed.revocations) {
      const at = Date.parse(r.tokens_valid_after);
      next.set(r.integration_id, Math.max(at, next.get(r.integration_id) ?? at));
    }
    if (failingSince) log(`[revocations] feed back after ${Math.round((Date.now() - failingSince.getTime()) / 1000)}s`);
    if (!list) log(`[revocations] loaded ${next.size} entries`);
    for (const [id, at] of next) {
      if (list && list.get(id) !== at) {
        log(`[revocations] integration ${id}: tokens issued at or before ${new Date(at).toISOString()} are now refused`);
      }
    }
    list = next;
    loadedAt = new Date();
    failingSince = undefined;
    return 'ok';
  }

  function refresh(): Promise<'ok' | 'failed'> {
    inflight ??= load().finally(() => {
      inflight = undefined;
    });
    return inflight;
  }

  function schedule() {
    timer = setTimeout(() => {
      void refresh().then(() => {
        if (running) schedule();
      });
    }, pollIntervalMs);
    timer.unref(); // never keep the process alive just for this
  }

  return {
    async isRevoked(integrationId, issuedAtSeconds) {
      if (!list && inflight) await inflight; // just started: wait for the first load
      if (!list) throw new RevocationsUnavailableError();
      const tokensValidAfter = list.get(integrationId);
      // iat has whole seconds; tokens_valid_after has milliseconds. "<=": a token
      // from the same second as the revoke came before it (auth-server gives
      // tokens issued after it an iat in the next second).
      return tokensValidAfter !== undefined && issuedAtSeconds * 1000 <= tokensValidAfter;
    },
    refresh,
    start() {
      if (running) return;
      running = true;
      void refresh().then(() => {
        if (running) schedule();
      });
    },
    stop() {
      running = false;
      clearTimeout(timer);
    },
  };
}

/** Throws the HTTP answer if this verified token may not be used. */
export async function checkNotRevoked(
  cache: Pick<RevocationCache, 'isRevoked'>,
  integration: Pick<Integration, 'id' | 'issuedAt'>,
  opts: { retryAfterSeconds: number; log?: (message: string) => void },
): Promise<void> {
  const log = opts.log ?? ((m) => console.warn(m));
  let revoked: boolean;
  try {
    revoked = await cache.isRevoked(integration.id, integration.issuedAt);
  } catch (err) {
    if (!(err instanceof RevocationsUnavailableError)) throw err;
    log(`[auth] cannot check revocations: ${err.message}`);
    throw new HttpProblem(503, 'revocations_unavailable', 'Tokens cannot be checked right now, retry shortly', {}, {
      'Retry-After': String(opts.retryAfterSeconds),
    });
  }
  if (revoked) {
    log(`[auth] token rejected: revoked (integration ${integration.id}, iat ${new Date(integration.issuedAt * 1000).toISOString()})`);
    throw new HttpProblem(401, 'token_revoked', 'The access token was revoked', {}, {
      'WWW-Authenticate': bearerChallenge({ code: 'invalid_token', description: 'The access token was revoked' }),
    });
  }
}

/**
 * Runs `work` with a deadline. The signal asks fetch to stop, but the race
 * doesn't depend on fetch listening to it: a feed that never answers (or a
 * body that never ends) can't stall the poller, which waits for each load
 * before scheduling the next one.
 */
async function withTimeout<T>(ms: number, work: (signal: AbortSignal) => Promise<T>): Promise<T> {
  const controller = new AbortController();
  let timer: NodeJS.Timeout | undefined;
  const deadline = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      const err = new DOMException(`no answer within ${ms} ms`, 'TimeoutError');
      controller.abort(err);
      reject(err);
    }, ms);
  });
  try {
    return await Promise.race([work(controller.signal), deadline]);
  } finally {
    clearTimeout(timer);
  }
}

/** "fetch failed" says nothing; the cause (ECONNREFUSED, timeout...) does. */
function describe(err: unknown): string {
  if (err instanceof DOMException && err.name === 'TimeoutError') return 'timed out';
  if (err instanceof Error) {
    const cause = err.cause as { code?: string; errors?: { code?: string }[] } | undefined;
    const code = cause?.code ?? cause?.errors?.[0]?.code;
    return code ? `${err.message} (${code})` : err.message;
  }
  return String(err);
}
