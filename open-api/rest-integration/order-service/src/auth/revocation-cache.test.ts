// The revocation list, against a fake feed (no network). Run: npm test
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { HttpProblem } from '../lib/problem.js';
import { checkNotRevoked, createRevocationCache, RevocationsUnavailableError } from './revocation-cache.js';

const ERP = '66e489a5-ea7f-44d0-aa45-17490da9e9d0';
const POS = '6963fd6a-052b-43a0-a703-cd828cc09c30';
const KEY = 'test-internal-key-0123456789abcdefghij';
const sec = (iso: string) => Date.parse(iso) / 1000;

type Entry = { integration_id: string; tokens_valid_after: string };
const ok = (revocations: Entry[]) => Response.json({ window_seconds: 360, revocations });

/** A fake fetch: answers with whatever `next` returns; records what it was sent. */
function fakeFeed(next: () => Response | Promise<Response>) {
  const calls: { url: string; headers: Headers }[] = [];
  const fetch = (async (url: string | URL | Request, init?: RequestInit) => {
    calls.push({ url: String(url), headers: new Headers(init?.headers) });
    return next();
  }) as typeof globalThis.fetch;
  return { fetch, calls };
}

function cacheWith(next: () => Response | Promise<Response>) {
  const feed = fakeFeed(next);
  const logs: string[] = [];
  const cache = createRevocationCache({
    url: 'http://auth.test/internal/v1/revocations',
    internalKey: KEY,
    fetch: feed.fetch,
    log: (m) => logs.push(m),
    timeoutMs: 50,
  });
  return { cache, logs, calls: feed.calls };
}

describe('createRevocationCache', () => {
  test('never loaded -> RevocationsUnavailableError (no guessing after a restart)', async () => {
    const { cache } = cacheWith(() => ok([]));
    await assert.rejects(cache.isRevoked(ERP, 0), RevocationsUnavailableError);
  });

  test('iat <= tokens_valid_after is refused; later tokens and other integrations are not', async () => {
    const { cache } = cacheWith(() => ok([{ integration_id: ERP, tokens_valid_after: '2026-12-21T10:00:00.300Z' }]));
    assert.equal(await cache.refresh(), 'ok');
    assert.equal(await cache.isRevoked(ERP, sec('2026-12-21T09:59:00Z')), true, 'a minute before');
    assert.equal(await cache.isRevoked(ERP, sec('2026-12-21T10:00:00Z')), true, 'same second, before the revoke');
    assert.equal(await cache.isRevoked(ERP, sec('2026-12-21T10:00:01Z')), false, 'next second: issued after');
    assert.equal(await cache.isRevoked(POS, sec('2026-12-21T09:59:00Z')), false, 'another integration');
  });

  test('a revoke exactly on a whole second also refuses a token from that second', async () => {
    const { cache } = cacheWith(() => ok([{ integration_id: ERP, tokens_valid_after: '2026-12-21T10:00:00.000Z' }]));
    await cache.refresh();
    assert.equal(await cache.isRevoked(ERP, sec('2026-12-21T10:00:00Z')), true);
  });

  test('sends the internal key to the configured URL', async () => {
    const { cache, calls } = cacheWith(() => ok([]));
    await cache.refresh();
    assert.equal(calls[0]!.url, 'http://auth.test/internal/v1/revocations');
    assert.equal(calls[0]!.headers.get('x-internal-key'), KEY);
  });

  test('each answer REPLACES the list: an entry the feed no longer returns is dropped', async () => {
    let answer: Entry[] = [{ integration_id: ERP, tokens_valid_after: '2026-12-21T10:00:00.300Z' }];
    const { cache } = cacheWith(() => ok(answer));
    await cache.refresh();
    assert.equal(await cache.isRevoked(ERP, sec('2026-12-21T09:59:00Z')), true);
    answer = [];
    await cache.refresh();
    assert.equal(await cache.isRevoked(ERP, sec('2026-12-21T09:59:00Z')), false);
  });

  test('feed down -> keeps the last list, warns ONCE, says when it is back', async () => {
    let down = false;
    const { cache, logs } = cacheWith(() => {
      if (down) throw new TypeError('fetch failed', { cause: { code: 'ECONNREFUSED' } });
      return ok([{ integration_id: ERP, tokens_valid_after: '2026-12-21T10:00:00.300Z' }]);
    });
    await cache.refresh();
    down = true;
    assert.equal(await cache.refresh(), 'failed');
    assert.equal(await cache.refresh(), 'failed');
    assert.equal(await cache.isRevoked(ERP, sec('2026-12-21T09:59:00Z')), true, 'old list still used');
    const warnings = logs.filter((l) => l.includes('feed unavailable'));
    assert.equal(warnings.length, 1);
    assert.match(warnings[0]!, /ECONNREFUSED.*keeping the list from .* \(1 entries\)/);
    down = false;
    await cache.refresh();
    assert.ok(logs.some((l) => l.includes('feed back after')));
  });

  test('401 (wrong key), a 500 or a malformed body -> failed, list kept', async () => {
    const answers = [
      () => ok([{ integration_id: ERP, tokens_valid_after: '2026-12-21T10:00:00.300Z' }]),
      () => new Response(null, { status: 401 }),
      () => new Response(null, { status: 500 }),
      () => Response.json({ revocations: [{ integration_id: 'ERP', tokens_valid_after: 'yesterday' }] }),
      () => new Response('<html>', { status: 200 }),
    ];
    let i = 0;
    const { cache, logs } = cacheWith(() => answers[i++]!());
    await cache.refresh();
    for (let n = 1; n < answers.length; n++) assert.equal(await cache.refresh(), 'failed', `answer ${n}`);
    assert.equal(await cache.isRevoked(ERP, sec('2026-12-21T09:59:00Z')), true);
    assert.match(logs.find((l) => l.includes('feed unavailable'))!, /HTTP 401 \(is INTERNAL_API_KEY the same/);
  });

  test('a feed that hangs (and ignores the abort signal) times out instead of stalling the poller', async () => {
    const { cache, logs } = cacheWith(() => new Promise<Response>(() => {}));
    assert.equal(await cache.refresh(), 'failed');
    assert.match(logs[0]!, /feed unavailable: timed out; no list yet/);
  });

  test('a request during the very first load waits for it instead of failing', async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const { cache, calls } = cacheWith(async () => {
      await gate;
      return ok([{ integration_id: ERP, tokens_valid_after: '2026-12-21T10:00:00.300Z' }]);
    });
    const loading = cache.refresh();
    const answer = cache.isRevoked(ERP, sec('2026-12-21T09:59:00Z'));
    void cache.refresh(); // shares the fetch already running
    release();
    assert.equal(await answer, true);
    await loading;
    assert.equal(calls.length, 1);
  });

  test('logs which integration became refused (for the demo), never the key', async () => {
    let answer: Entry[] = [];
    const { cache, logs } = cacheWith(() => ok(answer));
    await cache.refresh();
    answer = [{ integration_id: ERP, tokens_valid_after: '2026-12-21T10:00:00.300Z' }];
    await cache.refresh();
    assert.ok(logs.some((l) => l.includes(`integration ${ERP}: tokens issued at or before 2026-12-21T10:00:00.300Z`)));
    assert.ok(logs.every((l) => !l.includes(KEY)));
  });
});

describe('checkNotRevoked (the HTTP answer)', () => {
  const quiet = { retryAfterSeconds: 10, log: () => {} };
  const token = { id: ERP, issuedAt: sec('2026-12-21T09:59:00Z') };

  test('revoked -> 401 token_revoked with an RFC 6750 invalid_token challenge', async () => {
    const err = await checkNotRevoked({ isRevoked: async () => true }, token, quiet).catch((e: unknown) => e);
    assert.ok(err instanceof HttpProblem);
    assert.equal(err.status, 401);
    assert.equal(err.code, 'token_revoked');
    assert.match(err.headers['WWW-Authenticate']!, /^Bearer realm="order-service", error="invalid_token"/);
  });

  test('never loaded -> 503 revocations_unavailable with Retry-After', async () => {
    const cold = {
      isRevoked: async () => {
        throw new RevocationsUnavailableError();
      },
    };
    const err = await checkNotRevoked(cold, token, quiet).catch((e: unknown) => e);
    assert.ok(err instanceof HttpProblem);
    assert.equal(err.status, 503);
    assert.equal(err.code, 'revocations_unavailable');
    assert.equal(err.headers['Retry-After'], '10');
  });

  test('not revoked -> passes', async () => {
    await checkNotRevoked({ isRevoked: async () => false }, token, quiet);
  });

  test('any other error is a bug: rethrown as is (becomes a 500)', async () => {
    const broken = {
      isRevoked: async () => {
        throw new RangeError('bug');
      },
    };
    await assert.rejects(checkNotRevoked(broken, token, quiet), RangeError);
  });
});
