// Run: npm test
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';
import {
  CLIENT_ID_PATTERN,
  CLIENT_SECRET_PATTERN,
  findMatchingSecret,
  generateClientId,
  generateClientSecret,
  hashSecret,
  secretHint,
  secretMatches,
} from './secrets.js';

describe('generate', () => {
  test('client_id and client_secret have the documented formats', () => {
    for (let i = 0; i < 1_000; i++) {
      assert.match(generateClientId(), CLIENT_ID_PATTERN);
      assert.match(generateClientSecret(), CLIENT_SECRET_PATTERN);
    }
  });

  test('client_id pattern is the same as the DB CHECK constraint', () => {
    // db/auth/01_schema.sql: CHECK (client_id ~ '^int_[0-9A-Za-z]{22}$')
    assert.equal(CLIENT_ID_PATTERN.source, '^int_[0-9A-Za-z]{22}$');
  });

  test('no duplicates in 10,000 secrets', () => {
    const seen = new Set(Array.from({ length: 10_000 }, generateClientSecret));
    assert.equal(seen.size, 10_000);
  });

  test('every base62 char is equally likely (chi-square, no modulo bias)', () => {
    // 200,000 chars over 62 buckets -> ~3,226 each. For a uniform source the
    // chi-square statistic (61 degrees of freedom) is below 100.9 in 99.9% of runs.
    const counts = new Map<string, number>();
    let total = 0;
    while (total < 200_000) {
      for (const ch of generateClientSecret().slice('sk_int_'.length)) {
        counts.set(ch, (counts.get(ch) ?? 0) + 1);
        total++;
      }
    }
    assert.equal(counts.size, 62, 'all 62 chars appear');
    const expected = total / 62;
    let chi2 = 0;
    for (const n of counts.values()) chi2 += (n - expected) ** 2 / expected;
    assert.ok(chi2 < 100.9, `chi-square ${chi2.toFixed(1)} is too high: chars are not uniform`);
  });
});

describe('hash and hint', () => {
  const secret = 'sk_int_' + 'A'.repeat(39) + 'WxYz';

  test('hash is SHA-256 as 64 lowercase hex chars (the DB CHECK)', () => {
    const h = hashSecret(secret);
    assert.match(h, /^[0-9a-f]{64}$/);
    assert.equal(h, createHash('sha256').update(secret).digest('hex'));
  });

  test('hash is deterministic, and does not contain the secret', () => {
    assert.equal(hashSecret(secret), hashSecret(secret));
    assert.ok(!hashSecret(secret).includes('WxYz'));
  });

  test('hint is the last 4 chars', () => {
    assert.equal(secretHint(secret), 'WxYz');
  });
});

describe('verify', () => {
  test('round trip: generate -> store hash -> the same secret matches', () => {
    const secret = generateClientSecret();
    const stored = hashSecret(secret); // what the DB keeps
    assert.equal(secretMatches(secret, stored), true);
  });

  test('anything else does not match', () => {
    const secret = generateClientSecret();
    const stored = hashSecret(secret);
    const flipLast = secret.slice(0, -1) + (secret.endsWith('a') ? 'b' : 'a');
    assert.equal(secretMatches(flipLast, stored), false, 'one char different');
    assert.equal(secretMatches(generateClientSecret(), stored), false, 'another secret');
    assert.equal(secretMatches('', stored), false, 'empty');
    assert.equal(secretMatches(secret + ' ', stored), false, 'trailing space');
    assert.equal(secretMatches(secret.toLowerCase(), stored), false, 'case matters');
    assert.equal(secretMatches(stored, stored), false, 'presenting the HASH is not the secret');
  });

  test('a corrupt stored hash never matches (and does not throw)', () => {
    assert.equal(secretMatches(generateClientSecret(), 'abc'), false);
  });

  test('findMatchingSecret: current or grace secret, and which one', () => {
    const current = generateClientSecret();
    const grace = generateClientSecret();
    const rows = [
      { id: 'current', secretHash: hashSecret(current) },
      { id: 'grace', secretHash: hashSecret(grace) },
    ];
    assert.equal(findMatchingSecret(current, rows)?.id, 'current');
    assert.equal(findMatchingSecret(grace, rows)?.id, 'grace');
    assert.equal(findMatchingSecret(generateClientSecret(), rows), undefined);
    assert.equal(findMatchingSecret(current, []), undefined);
  });
});
