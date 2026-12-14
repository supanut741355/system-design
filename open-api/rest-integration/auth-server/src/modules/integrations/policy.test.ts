// The create policy with the seed's memberships (DESIGN.md §4.3), no DB needed.
// Run: npm test
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import type { Membership } from '../../lib/permissions.js';
import { checkCreatePolicy } from './policy.js';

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
