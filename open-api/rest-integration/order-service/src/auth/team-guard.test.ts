// The tenant + permission decision. Run: npm test
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { checkTeamAccess } from './team-guard.js';

const ALPHA = 'a1fa0000-0000-4000-8000-00000000000a';
const BETA = 'be7a0000-0000-4000-8000-00000000000b';
// ERP Sync's token
const ERP = { [ALPHA]: ['orders:cancel', 'orders:read', 'orders:write'], [BETA]: ['orders:read'] };
// POS Alpha's token
const POS = { [ALPHA]: ['orders:read'] };

describe('checkTeamAccess', () => {
  test('#7 ERP Sync reads Alpha -> allowed', () => {
    assert.equal(checkTeamAccess(ERP, ALPHA, 'orders:read'), 'allowed');
  });

  test('ERP Sync reads Beta -> allowed (read is granted there too)', () => {
    assert.equal(checkTeamAccess(ERP, BETA, 'orders:read'), 'allowed');
  });

  test('#8 ERP Sync writes to Beta -> insufficient_scope (write is only granted in Alpha)', () => {
    assert.equal(checkTeamAccess(ERP, BETA, 'orders:write'), 'insufficient_scope');
  });

  test('#9 POS Alpha reads Beta -> team_not_granted', () => {
    assert.equal(checkTeamAccess(POS, BETA, 'orders:read'), 'team_not_granted');
  });

  test('a permission held in ANOTHER team does not count', () => {
    assert.equal(checkTeamAccess(ERP, BETA, 'orders:cancel'), 'insufficient_scope');
  });

  test('team only (no permission asked) -> allowed if the team is granted', () => {
    assert.equal(checkTeamAccess(POS, ALPHA), 'allowed');
    assert.equal(checkTeamAccess(POS, BETA), 'team_not_granted');
  });

  test('prototype keys are not teams', () => {
    for (const t of ['__proto__', 'constructor', 'toString', 'hasOwnProperty']) {
      assert.equal(checkTeamAccess(POS, t, 'orders:read'), 'team_not_granted', t);
    }
  });

  test('an empty teams map grants nothing', () => {
    assert.equal(checkTeamAccess({}, ALPHA, 'orders:read'), 'team_not_granted');
  });
});
