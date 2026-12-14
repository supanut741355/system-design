// Request validation for orders. Run: npm test
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { CreateOrderBody, ListOrdersQuery } from './schemas.js';

const ok = (body: unknown) => {
  const r = CreateOrderBody.safeParse(body);
  assert.ok(r.success, JSON.stringify(r.error?.issues));
  return r.data;
};
const bad = (body: unknown) => assert.equal(CreateOrderBody.safeParse(body).success, false, JSON.stringify(body));

describe('CreateOrderBody', () => {
  test('valid: name trimmed, amount as a string or a number', () => {
    assert.deepEqual(ok({ customer_name: '  Lotus Tea  ', total_amount: '12.50' }), { customer_name: 'Lotus Tea', total_amount: '12.50' });
    assert.deepEqual(ok({ customer_name: 'A', total_amount: 99 }), { customer_name: 'A', total_amount: '99' });
    assert.equal(ok({ customer_name: 'A', total_amount: 0 }).total_amount, '0');
    assert.equal(ok({ customer_name: 'A', total_amount: '9999999999.99' }).total_amount, '9999999999.99');
  });

  test('amounts that are not money', () => {
    for (const total_amount of [-1, '-1', '1.005', 1.005, '1e3', '12,50', 'abc', '', ' ', '10000000000', 1e21, Number.NaN, null, true]) {
      bad({ customer_name: 'A', total_amount });
    }
  });

  test('names', () => {
    bad({ customer_name: '', total_amount: 1 });
    bad({ customer_name: '   ', total_amount: 1 });
    bad({ customer_name: 'x'.repeat(201), total_amount: 1 });
    bad({ customer_name: 42, total_amount: 1 });
    ok({ customer_name: 'x'.repeat(200), total_amount: 1 });
  });

  test('the team comes ONLY from the URL: a body team_id is refused, as is status', () => {
    bad({ customer_name: 'A', total_amount: 1, team_id: 'be7a0000-0000-4000-8000-00000000000b' });
    bad({ customer_name: 'A', total_amount: 1, status: 'paid' });
  });

  test('missing fields / not an object', () => {
    bad({});
    bad({ customer_name: 'A' });
    bad([]);
    bad('A');
  });
});

describe('ListOrdersQuery', () => {
  test('defaults and limits', () => {
    assert.deepEqual(ListOrdersQuery.parse({}), { limit: 50 });
    assert.deepEqual(ListOrdersQuery.parse({ status: 'pending', limit: '5' }), { status: 'pending', limit: 5 });
    for (const q of [{ limit: '0' }, { limit: '101' }, { limit: 'x' }, { status: 'shipped' }]) {
      assert.equal(ListOrdersQuery.safeParse(q).success, false, JSON.stringify(q));
    }
  });
});
