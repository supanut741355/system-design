// The create policy with the seed's memberships (DESIGN.md §4.3), no DB needed.
// Run: npm test
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import type { Membership } from '../../lib/permissions.js';
import { checkCreatePolicy, checkReadAccess, checkRevokePolicy, checkRotatePolicy } from './policy.js';

const ALPHA = 'a1fa0000-0000-4000-8000-00000000000a';
const BETA = 'be7a0000-0000-4000-8000-00000000000b';
const ALL = ['integrations:create', 'integrations:read', 'integrations:revoke', 'integrations:rotate', 'orders:cancel', 'orders:read', 'orders:write'];
const ADMIN = ['integrations:create', 'integrations:read', 'integrations:rotate', 'orders:read', 'orders:write'];

const m = (teamId: string, role: string, permissions: string[], isPrimaryOwner = false): Membership => ({
  teamId, teamName: teamId === ALPHA ? 'Alpha' : 'Beta', role, isPrimaryOwner, permissions,
});
const alice = [m(ALPHA, 'owner', ALL, true), m(BETA, 'admin', ADMIN)];
const bob = [m(ALPHA, 'admin', ADMIN)];

describe('checkCreatePolicy (seed memberships)', () => {
  test('#1 alice: Alpha [read, write, cancel] + Beta [read] -> allowed', () => {
    const grants = [
      { team_id: ALPHA, permissions: ['orders:read', 'orders:write', 'orders:cancel'] },
      { team_id: BETA, permissions: ['orders:read'] },
    ];
    assert.equal(checkCreatePolicy(alice, grants), undefined);
  });

  test('#2 alice: Beta [orders:cancel] -> grant_exceeds_ceiling (she is an admin in Beta)', () => {
    assert.deepEqual(checkCreatePolicy(alice, [{ team_id: BETA, permissions: ['orders:cancel'] }]), {
      code: 'grant_exceeds_ceiling', teamId: BETA, permission: 'orders:cancel',
    });
  });

  test('#3 bob: any grant on Beta -> insufficient_team_permission (not a member)', () => {
    assert.deepEqual(checkCreatePolicy(bob, [{ team_id: BETA, permissions: ['orders:read'] }]), {
      code: 'insufficient_team_permission', teamId: BETA, permission: 'integrations:create',
    });
  });

  test('#4 bob: Alpha [orders:cancel] -> grant_exceeds_ceiling', () => {
    assert.equal(checkCreatePolicy(bob, [{ team_id: ALPHA, permissions: ['orders:cancel'] }])?.code, 'grant_exceeds_ceiling');
  });

  test('#5 bob: Alpha [orders:read] -> allowed', () => {
    assert.equal(checkCreatePolicy(bob, [{ team_id: ALPHA, permissions: ['orders:read'] }]), undefined);
  });

  test('ALL teams: one allowed team does not cover another', () => {
    const grants = [
      { team_id: ALPHA, permissions: ['orders:read'] }, // fine for bob
      { team_id: BETA, permissions: ['orders:read'] }, // not fine
    ];
    assert.equal(checkCreatePolicy(bob, grants)?.teamId, BETA);
  });

  test('member without integrations:create is refused even for permissions they hold', () => {
    const viewer = [m(ALPHA, 'admin', ['integrations:read', 'orders:read'])];
    assert.equal(checkCreatePolicy(viewer, [{ team_id: ALPHA, permissions: ['orders:read'] }])?.code, 'insufficient_team_permission');
  });

  test('a team that does not exist is refused exactly like one you are not in', () => {
    const unknown = '00000000-0000-4000-8000-000000000000';
    assert.deepEqual(
      { ...checkCreatePolicy(bob, [{ team_id: unknown, permissions: ['orders:read'] }]), teamId: 'x' },
      { ...checkCreatePolicy(bob, [{ team_id: BETA, permissions: ['orders:read'] }]), teamId: 'x' },
    );
  });

  test('the first failure in request order is reported', () => {
    const grants = [
      { team_id: ALPHA, permissions: ['orders:read', 'orders:cancel', 'orders:write'] },
      { team_id: BETA, permissions: ['orders:read'] },
    ];
    assert.deepEqual(checkCreatePolicy(bob, grants), { code: 'grant_exceeds_ceiling', teamId: ALPHA, permission: 'orders:cancel' });
  });
});

describe('checkReadAccess: integrations:read in ANY granted team', () => {
  const carol = [m(BETA, 'owner', ALL, true)];
  const noRead = (ms: Membership[], teamId: string) =>
    ms.map((x) => (x.teamId === teamId ? { ...x, permissions: x.permissions.filter((p) => p !== 'integrations:read') } : x));

  test('ERP Sync (Alpha + Beta): alice, bob and carol can all read it', () => {
    for (const who of [alice, bob, carol]) assert.equal(checkReadAccess(who, [ALPHA, BETA]), 'allowed');
  });

  test('POS Alpha (Alpha only): carol is in no granted team -> not_found (404)', () => {
    assert.equal(checkReadAccess(carol, [ALPHA]), 'not_found');
  });

  test('a member of the granted team without integrations:read -> forbidden (403)', () => {
    assert.equal(checkReadAccess(noRead(bob, ALPHA), [ALPHA]), 'forbidden');
  });

  test('ANY: losing read in Beta does not matter while alice still has it in Alpha', () => {
    assert.equal(checkReadAccess(noRead(alice, BETA), [ALPHA, BETA]), 'allowed');
    assert.equal(checkReadAccess(noRead(alice, BETA), [BETA]), 'forbidden');
  });

  test('no memberships at all -> not_found', () => {
    assert.equal(checkReadAccess([], [ALPHA]), 'not_found');
  });
});

describe('checkRotatePolicy: integrations:rotate in EVERY granted team', () => {
  const carol = [m(BETA, 'owner', ALL, true)];
  const ERP = [ALPHA, BETA]; // ERP Sync's teams
  const POS = [ALPHA]; // POS Alpha's

  test('alice rotates ERP Sync: rotate in Alpha (owner) and in Beta (admin) -> allowed', () => {
    assert.deepEqual(checkRotatePolicy(alice, ERP), { result: 'allowed' });
  });

  test('#11 carol rotates ERP Sync: primary owner of Beta, but not in Alpha -> denied, Alpha', () => {
    assert.deepEqual(checkRotatePolicy(carol, ERP), { result: 'denied', teamId: ALPHA });
  });

  test('bob rotates POS Alpha (admins have rotate) -> allowed; ERP Sync -> denied, Beta', () => {
    assert.deepEqual(checkRotatePolicy(bob, POS), { result: 'allowed' });
    assert.deepEqual(checkRotatePolicy(bob, ERP), { result: 'denied', teamId: BETA });
  });

  test('a member whose role lost rotate -> denied, that team', () => {
    const bobNoRotate = [m(ALPHA, 'admin', ADMIN.filter((p) => p !== 'integrations:rotate'))];
    assert.deepEqual(checkRotatePolicy(bobNoRotate, POS), { result: 'denied', teamId: ALPHA });
  });

  test('carol and POS Alpha (no shared team) -> not_found, like the detail endpoint', () => {
    assert.deepEqual(checkRotatePolicy(carol, POS), { result: 'not_found' });
  });

  test('read is not enough', () => {
    assert.deepEqual(checkRotatePolicy([m(ALPHA, 'admin', ['integrations:read'])], POS), { result: 'denied', teamId: ALPHA });
  });
});

describe('checkRevokePolicy: integrations:revoke in ANY granted team', () => {
  const carol = [m(BETA, 'owner', ALL, true)];
  const dave = [m(ALPHA, 'owner', ALL)]; // owner of Alpha, not the primary owner
  const ERP = [ALPHA, BETA];
  const POS = [ALPHA];

  test('#15 carol revokes ERP Sync: revoke in Beta is enough, even though she is not in Alpha', () => {
    assert.equal(checkRevokePolicy(carol, ERP), 'allowed');
  });

  test('#14 bob revokes POS Alpha: admins have no revoke -> denied', () => {
    assert.equal(checkRevokePolicy(bob, POS), 'denied');
  });

  test('alice: revoke in Alpha (owner) but not in Beta (admin) -> allowed for ERP Sync', () => {
    assert.equal(checkRevokePolicy(alice, ERP), 'allowed');
  });

  test('#23 dave after Alpha owners lose revoke -> denied', () => {
    const daveNoRevoke = [m(ALPHA, 'owner', ALL.filter((p) => p !== 'integrations:revoke'))];
    assert.equal(checkRevokePolicy(dave, POS), 'allowed');
    assert.equal(checkRevokePolicy(daveNoRevoke, POS), 'denied');
  });

  test('carol and POS Alpha (no shared team) -> not_found', () => {
    assert.equal(checkRevokePolicy(carol, POS), 'not_found');
  });

  test('revoke in a team the integration does NOT reach does not count', () => {
    assert.equal(checkRevokePolicy([m(BETA, 'owner', ALL), m(ALPHA, 'admin', ADMIN)], POS), 'denied');
  });
});
