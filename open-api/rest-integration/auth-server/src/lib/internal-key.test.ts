// Run: npm test
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { internalKeyMatches } from './internal-key.js';

const KEY = 'k'.repeat(40);

test('the right key matches', () => {
  assert.equal(internalKeyMatches(KEY, KEY), true);
});

test('missing, empty, wrong, a prefix or a longer value do not', () => {
  for (const presented of [undefined, '', 'x'.repeat(40), KEY.slice(0, 39), `${KEY}k`, KEY.toUpperCase()]) {
    assert.equal(internalKeyMatches(presented, KEY), false, String(presented));
  }
});
