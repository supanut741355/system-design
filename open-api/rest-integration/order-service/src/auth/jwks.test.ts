// The key resolver against a FAKE auth-server (a fetch function we control).
// Run: npm test
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { errors, exportJWK, generateKeyPair, type JWK, jwtVerify, SignJWT } from 'jose';
import { createKeyResolver, JwksUnavailableError } from './jwks.js';

async function makeKey(kid: string) {
  const { publicKey, privateKey } = await generateKeyPair('RS256');
  const jwk: JWK = { ...(await exportJWK(publicKey)), kid, alg: 'RS256', use: 'sig' };
  const sign = () =>
    new SignJWT({}).setProtectedHeader({ alg: 'RS256', kid, typ: 'at+jwt' }).setIssuedAt().setExpirationTime('5m').sign(privateKey);
  return { jwk, sign };
}

/** A fake auth-server: serves `keys` while up, refuses connections while down. */
function fakeAuthServer(keys: JWK[]) {
  const server = {
    up: true,
    status: 200,
    keys,
    calls: 0,
    fetch: (async () => {
      server.calls++;
      if (!server.up) throw new TypeError('fetch failed'); // what Node's fetch throws on ECONNREFUSED
      return new Response(JSON.stringify({ keys: server.keys }), { status: server.status });
    }) as unknown as typeof fetch,
  };
  return server;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const URL_ = 'http://auth.test/.well-known/jwks.json';

describe('createKeyResolver', () => {
  test('fetches once, then verifies from the cache', async () => {
    const a = await makeKey('a');
    const auth = fakeAuthServer([a.jwk]);
    const { getKey } = createKeyResolver({ url: URL_, cacheMaxAgeMs: 60_000, fetch: auth.fetch });
    for (let i = 0; i < 20; i++) await jwtVerify(await a.sign(), getKey);
    assert.equal(auth.calls, 1);
  });

  test('cold cache + auth-server down -> JwksUnavailableError (the route answers 503)', async () => {
    const a = await makeKey('a');
    const auth = fakeAuthServer([a.jwk]);
    auth.up = false;
    const { getKey } = createKeyResolver({ url: URL_, cacheMaxAgeMs: 60_000, fetch: auth.fetch });
    await assert.rejects(jwtVerify(await a.sign(), getKey), JwksUnavailableError);
  });

  test('warm cache + auth-server down -> keeps verifying with the last known keys', async () => {
    const a = await makeKey('a');
    const auth = fakeAuthServer([a.jwk]);
    const { getKey } = createKeyResolver({ url: URL_, cacheMaxAgeMs: 5, retryAfterFailureMs: 60_000, fetch: auth.fetch });
    await jwtVerify(await a.sign(), getKey);
    auth.up = false;
    await sleep(10); // cache is now stale: the next call tries to refetch
    const warn = console.warn;
    console.warn = () => {};
    try {
      await jwtVerify(await a.sign(), getKey); // refetch fails -> fallback
      assert.equal(auth.calls, 2);
      for (let i = 0; i < 10; i++) await jwtVerify(await a.sign(), getKey);
      assert.equal(auth.calls, 2, 'right after a failure, requests do not wait on auth-server again');
    } finally {
      console.warn = warn;
    }
  });

  test('a non-200 from auth-server counts as an outage too', async () => {
    const a = await makeKey('a');
    const auth = fakeAuthServer([a.jwk]);
    const { getKey } = createKeyResolver({ url: URL_, cacheMaxAgeMs: 5, fetch: auth.fetch });
    await jwtVerify(await a.sign(), getKey);
    auth.status = 500;
    await sleep(10);
    const warn = console.warn;
    console.warn = () => {};
    try {
      await jwtVerify(await a.sign(), getKey);
    } finally {
      console.warn = warn;
    }
  });

  test('unknown kid while auth-server is down -> no matching key (401), not a 503', async () => {
    const a = await makeKey('a');
    const b = await makeKey('b');
    const auth = fakeAuthServer([a.jwk]);
    const { getKey } = createKeyResolver({ url: URL_, cacheMaxAgeMs: 60_000, cooldownMs: 0, fetch: auth.fetch });
    await jwtVerify(await a.sign(), getKey);
    auth.up = false;
    const warn = console.warn;
    console.warn = () => {};
    try {
      await assert.rejects(jwtVerify(await b.sign(), getKey), errors.JWKSNoMatchingKey);
    } finally {
      console.warn = warn;
    }
  });

  test('new signing key (key rotation): an unknown kid triggers one refetch', async () => {
    const a = await makeKey('a');
    const b = await makeKey('b');
    const auth = fakeAuthServer([a.jwk]);
    const { getKey } = createKeyResolver({ url: URL_, cacheMaxAgeMs: 60_000, cooldownMs: 0, fetch: auth.fetch });
    await jwtVerify(await a.sign(), getKey);
    auth.keys = [b.jwk, a.jwk]; // auth-server publishes b
    await jwtVerify(await b.sign(), getKey);
    assert.equal(auth.calls, 2);
  });

  test('junk kids cannot make us hammer auth-server (cooldown)', async () => {
    const a = await makeKey('a');
    const junk = await makeKey('junk');
    const auth = fakeAuthServer([a.jwk]);
    const { getKey } = createKeyResolver({ url: URL_, cacheMaxAgeMs: 60_000, fetch: auth.fetch }); // default 30 s cooldown
    await jwtVerify(await a.sign(), getKey);
    for (let i = 0; i < 20; i++) await assert.rejects(jwtVerify(await junk.sign(), getKey), errors.JWKSNoMatchingKey);
    assert.equal(auth.calls, 1);
  });

  test('warmUp reports what happened and never throws', async () => {
    const a = await makeKey('a');
    const auth = fakeAuthServer([a.jwk]);
    assert.match(await createKeyResolver({ url: URL_, cacheMaxAgeMs: 60_000, fetch: auth.fetch }).warmUp(), /loaded 1 key\(s\).*: a$/);
    auth.up = false;
    assert.match(await createKeyResolver({ url: URL_, cacheMaxAgeMs: 60_000, fetch: auth.fetch }).warmUp(), /could not load/);
  });
});
