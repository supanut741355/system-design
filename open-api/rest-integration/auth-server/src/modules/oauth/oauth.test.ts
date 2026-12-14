// Pure parts of POST /oauth/token. Run: npm test
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { createRateLimiter } from '../../lib/rate-limit.js';
import { parseBasicAuth } from './client-auth.js';
import { buildTeamsClaim } from './integration-token.js';
import { OAuthError } from './oauth-error.js';

const ALPHA = 'a1fa0000-0000-4000-8000-00000000000a';
const BETA = 'be7a0000-0000-4000-8000-00000000000b';
const ERP = { [ALPHA]: ['orders:cancel', 'orders:read', 'orders:write'], [BETA]: ['orders:read'] };

describe('buildTeamsClaim', () => {
  test('no scope -> exactly the grants', () => {
    assert.deepEqual(buildTeamsClaim(ERP), ERP);
  });

  test('scope=orders:read -> every team keeps only read', () => {
    assert.deepEqual(buildTeamsClaim(ERP, 'orders:read'), { [ALPHA]: ['orders:read'], [BETA]: ['orders:read'] });
  });

  test('scope=orders:cancel -> Beta has none left, so Beta is dropped', () => {
    assert.deepEqual(buildTeamsClaim(ERP, 'orders:cancel'), { [ALPHA]: ['orders:cancel'] });
  });

  test('several scopes, extra spaces', () => {
    assert.deepEqual(buildTeamsClaim(ERP, '  orders:write   orders:read '), {
      [ALPHA]: ['orders:read', 'orders:write'],
      [BETA]: ['orders:read'],
    });
  });

  test('asking for more than the grants -> invalid_scope (never widens)', () => {
    const pos = { [ALPHA]: ['orders:read'] };
    assert.throws(() => buildTeamsClaim(pos, 'orders:read orders:write'), (e: unknown) =>
      e instanceof OAuthError && e.error === 'invalid_scope' && e.message.includes('orders:write'));
  });

  test('empty scope -> invalid_scope', () => {
    assert.throws(() => buildTeamsClaim(ERP, '   '), (e: unknown) => e instanceof OAuthError && e.error === 'invalid_scope');
  });
});

describe('parseBasicAuth', () => {
  const b64 = (s: string) => Buffer.from(s).toString('base64');

  test('id:secret', () => {
    assert.deepEqual(parseBasicAuth(`Basic ${b64('int_abc:sk_int_xyz')}`), { clientId: 'int_abc', clientSecret: 'sk_int_xyz' });
  });

  test('scheme is case-insensitive; the secret may contain ":"', () => {
    assert.deepEqual(parseBasicAuth(`basic ${b64('int_abc:a:b')}`), { clientId: 'int_abc', clientSecret: 'a:b' });
  });

  test('form-urlencoded values are decoded (RFC 6749 §2.3.1)', () => {
    assert.deepEqual(parseBasicAuth(`Basic ${b64('int%5Fabc:s%2Bt+u')}`), { clientId: 'int_abc', clientSecret: 's+t u' });
  });

  test('malformed -> undefined', () => {
    for (const h of ['Bearer abc', 'Basic', 'Basic !!!', `Basic ${b64('no-colon')}`, `Basic ${b64(':secret')}`, `Basic ${b64('id:%E0%A4%A')}`]) {
      assert.equal(parseBasicAuth(h), undefined, h);
    }
  });
});

describe('createRateLimiter (fixed window)', () => {
  test('allows `limit` hits per window per key, then says when to retry', () => {
    let t = 0;
    const rl = createRateLimiter({ limit: 3, windowMs: 60_000, now: () => t });
    assert.deepEqual([1, 2, 3].map(() => rl.hit('a').allowed), [true, true, true]);
    const fourth = rl.hit('a');
    assert.equal(fourth.allowed, false);
    assert.equal(fourth.retryAfterSeconds, 60);
    assert.equal(rl.hit('b').allowed, true, 'other keys are independent');
    t = 45_000;
    assert.equal(rl.hit('a').retryAfterSeconds, 15);
    t = 60_000;
    assert.equal(rl.hit('a').allowed, true, 'a new window starts');
  });

  test('peek does not count', () => {
    const rl = createRateLimiter({ limit: 1, windowMs: 1000, now: () => 0 });
    assert.equal(rl.peek('a').allowed, true);
    assert.equal(rl.peek('a').allowed, true);
    assert.equal(rl.hit('a').allowed, true);
    assert.equal(rl.peek('a').allowed, false);
  });
});
