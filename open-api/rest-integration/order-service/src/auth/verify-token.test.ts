// Token verification with a key made inside the test (no network, no auth-server).
// Run: npm test
import assert from 'node:assert/strict';
import { createSecretKey } from 'node:crypto';
import { before, describe, test } from 'node:test';
import { createLocalJWKSet, exportJWK, exportSPKI, generateKeyPair, type JWTPayload, SignJWT } from 'jose';
import { HttpProblem } from '../lib/problem.js';
import { JwksUnavailableError } from './jwks.js';
import { createTokenVerifier, readBearerToken } from './verify-token.js';

const ISSUER = 'http://localhost:3001';
const ALPHA = 'a1fa0000-0000-4000-8000-00000000000a';
const INTEGRATION = '66e489a5-ea7f-44d0-aa45-17490da9e9d0';
const KID = 'test-key';

let privateKey: CryptoKey;
let publicPem: string;
let verify: (token: string) => Promise<unknown>;
let logs: string[];

before(async () => {
  const pair = await generateKeyPair('RS256', { extractable: true });
  privateKey = pair.privateKey;
  publicPem = await exportSPKI(pair.publicKey); // what an attacker can download
  const keys = createLocalJWKSet({ keys: [{ ...(await exportJWK(pair.publicKey)), kid: KID, alg: 'RS256', use: 'sig' }] });
  verify = createTokenVerifier({ keys, issuer: ISSUER, log: (m) => logs.push(m) });
});

const now = () => Math.floor(Date.now() / 1000);

/** A token like auth-server's; `claims` override any field (undefined removes it). */
function sign(claims: JWTPayload = {}, header: Record<string, unknown> = {}, key: CryptoKey = privateKey) {
  const payload: JWTPayload = {
    iss: ISSUER,
    aud: 'order-service',
    sub: INTEGRATION,
    client_id: 'int_test',
    jti: 'jti-1',
    iat: now(),
    exp: now() + 300,
    teams: { [ALPHA]: ['orders:read'] },
    ...claims,
  };
  return new SignJWT(payload).setProtectedHeader({ alg: 'RS256', kid: KID, typ: 'at+jwt', ...header }).sign(key);
}

/** Expect a rejection with this status + code; returns the log lines it produced. */
async function rejects(token: string | Promise<string>, status: number, code: string) {
  logs = [];
  await assert.rejects(verify(await token), (e: unknown) => {
    assert.ok(e instanceof HttpProblem, `expected HttpProblem, got ${String(e)}`);
    assert.equal(e.status, status);
    assert.equal(e.code, code);
    return true;
  });
  return logs.join('\n');
}

describe('createTokenVerifier', () => {
  test('a valid integration token -> the integration', async () => {
    const me = await verify(await sign());
    assert.deepEqual(me, {
      id: INTEGRATION,
      clientId: 'int_test',
      teams: { [ALPHA]: ['orders:read'] },
      tokenId: 'jti-1',
      issuedAt: (me as { issuedAt: number }).issuedAt,
      expiresAt: (me as { expiresAt: Date }).expiresAt,
    });
  });

  test('a USER token (aud=management-api) -> 401, reason: aud', async () => {
    const log = await rejects(sign({ aud: 'management-api', csrf_hash: 'x' }), 401, 'token_invalid');
    assert.match(log, /aud/);
  });

  test('wrong typ (a plain JWT, e.g. an ID token) -> 401, reason: typ', async () => {
    assert.match(await rejects(sign({}, { typ: 'JWT' }), 401, 'token_invalid'), /typ/);
  });

  test('another issuer -> 401, reason: iss', async () => {
    assert.match(await rejects(sign({ iss: 'http://evil.example' }), 401, 'token_invalid'), /iss/);
  });

  test('expired -> 401 token_expired, with error_description in WWW-Authenticate', async () => {
    logs = [];
    const token = await sign({ iat: now() - 400, exp: now() - 60 });
    await assert.rejects(verify(token), (e: unknown) => {
      assert.ok(e instanceof HttpProblem);
      assert.equal(e.code, 'token_expired');
      assert.equal(e.headers['WWW-Authenticate'], 'Bearer realm="order-service", error="invalid_token", error_description="The access token expired"');
      return true;
    });
  });

  test('expired 2 s ago -> still accepted (5 s clock tolerance); 10 s ago -> expired', async () => {
    await verify(await sign({ exp: now() - 2 }));
    await rejects(sign({ exp: now() - 10 }), 401, 'token_expired');
  });

  test('signed by a different key with the same kid -> 401, bad signature', async () => {
    const other = (await generateKeyPair('RS256')).privateKey;
    assert.match(await rejects(sign({}, {}, other), 401, 'token_invalid'), /SIGNATURE/);
  });

  test('unknown kid -> 401', async () => {
    assert.match(await rejects(sign({}, { kid: 'nope' }), 401, 'token_invalid'), /NO_MATCHING_KEY/);
  });

  test('alg "none" (unsigned) -> 401, algorithm not allowed', async () => {
    const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const unsigned = `${b64({ alg: 'none', typ: 'at+jwt' })}.${b64({ iss: ISSUER, aud: 'order-service', sub: INTEGRATION, client_id: 'x', jti: 'j', iat: now(), exp: now() + 300, teams: {} })}.`;
    assert.match(await rejects(unsigned, 401, 'token_invalid'), /ALG_NOT_ALLOWED/);
  });

  test('alg confusion: HS256 "signed" with the PUBLIC key as the secret -> 401', async () => {
    const forged = await new SignJWT({ client_id: 'x', teams: { [ALPHA]: ['orders:cancel'] } })
      .setProtectedHeader({ alg: 'HS256', kid: KID, typ: 'at+jwt' })
      .setIssuer(ISSUER).setAudience('order-service').setSubject(INTEGRATION).setJti('j')
      .setIssuedAt().setExpirationTime('5m')
      .sign(createSecretKey(Buffer.from(publicPem)));
    assert.match(await rejects(forged, 401, 'token_invalid'), /ALG_NOT_ALLOWED/);
  });

  test('no teams claim -> 401', async () => {
    await rejects(sign({ teams: undefined }), 401, 'token_invalid');
  });

  test('teams with a non-uuid key or an empty list -> 401, bad claims', async () => {
    assert.match(await rejects(sign({ teams: { alpha: ['orders:read'] } }), 401, 'token_invalid'), /bad claims/);
    assert.match(await rejects(sign({ teams: { [ALPHA]: [] } }), 401, 'token_invalid'), /bad claims/);
  });

  test('a flat `scope` instead of teams does not help -> 401', async () => {
    await rejects(sign({ teams: undefined, scope: 'orders:read orders:cancel' }), 401, 'token_invalid');
  });

  test('keys unavailable (cold cache, auth-server down) -> 503 jwks_unavailable + Retry-After', async () => {
    const down = createTokenVerifier({ keys: async () => { throw new JwksUnavailableError(new TypeError('fetch failed')); }, issuer: ISSUER, log: () => {} });
    await assert.rejects(down(await sign()), (e: unknown) =>
      e instanceof HttpProblem && e.status === 503 && e.code === 'jwks_unavailable' && e.headers['Retry-After'] === '5');
  });

  test('a bug in key lookup is NOT turned into a 401 (it stays a 500)', async () => {
    const buggy = createTokenVerifier({ keys: async () => { throw new Error('bug'); }, issuer: ISSUER, log: () => {} });
    await assert.rejects(buggy(await sign()), (e: unknown) => !(e instanceof HttpProblem) && (e as Error).message === 'bug');
  });
});

describe('readBearerToken', () => {
  const problem = (header: string | undefined) => {
    try {
      readBearerToken(header);
    } catch (e) {
      return e as HttpProblem;
    }
    assert.fail('expected a problem');
  };

  test('Bearer <token> (scheme case-insensitive)', () => {
    assert.equal(readBearerToken('Bearer aaa.bbb.ccc'), 'aaa.bbb.ccc');
    assert.equal(readBearerToken('bearer   aaa.bbb.ccc  '), 'aaa.bbb.ccc');
  });

  test('missing, empty or another scheme -> 401 unauthenticated, challenge without an error', () => {
    for (const h of [undefined, '', 'Bearer', 'Bearer   ', 'Basic aW50X2E6Yg==', 'Token abc']) {
      const p = problem(h);
      assert.equal(p.code, 'unauthenticated', String(h));
      assert.equal(p.headers['WWW-Authenticate'], 'Bearer realm="order-service"');
    }
  });

  test('Bearer with junk -> 401 token_invalid', () => {
    for (const h of ['Bearer a b', 'Bearer <script>', 'Bearer a"b']) {
      assert.equal(problem(h).code, 'token_invalid', h);
    }
  });
});
