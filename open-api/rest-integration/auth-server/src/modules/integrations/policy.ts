// Who may create an integration with these grants (DESIGN.md §4.4).
//
//   for EVERY team in grants:
//     1. the caller holds integrations:create in that team     else 403 insufficient_team_permission
//     2. the caller holds EACH granted permission in that team  else 403 grant_exceeds_ceiling
//
// "Giving access needs ALL teams": without rule 1 for every team, an admin of
// Alpha could hand an integration access to Beta. Without rule 2 (the
// ceiling), anyone could create an integration more powerful than themselves.
//
// A pure function (no DB, no Express), so the rules are unit-tested on their
// own in policy.test.ts. The first failure is returned, in request order.
import type { Membership } from '../../lib/permissions.js';
import type { GrantInput } from './schemas.js';

export interface PolicyDenial {
  code: 'insufficient_team_permission' | 'grant_exceeds_ceiling';
  teamId: string;
  permission: string;
}

export function checkCreatePolicy(memberships: Membership[], grants: GrantInput[]): PolicyDenial | undefined {
  const byTeam = new Map(memberships.map((m) => [m.teamId, m]));

  for (const grant of grants) {
    // Not a member, or no such team: the caller holds nothing there. Both get
    // the same answer, so the response doesn't reveal whether the team exists.
    const held = new Set(byTeam.get(grant.team_id)?.permissions ?? []);

    if (!held.has('integrations:create')) {
      return { code: 'insufficient_team_permission', teamId: grant.team_id, permission: 'integrations:create' };
    }
    for (const permission of grant.permissions) {
      if (!held.has(permission)) {
        return { code: 'grant_exceeds_ceiling', teamId: grant.team_id, permission };
      }
    }
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// Who may READ one integration (GET /v1/integrations/:id), DESIGN.md §4.4:
// integrations:read in ANY team the integration has a grant on.
//
//   member of no granted team            -> 'not_found'  (404: outsiders can't
//                                            even learn that it exists)
//   member of a granted team, but without
//   integrations:read in any of them      -> 'forbidden'  (403)
//   integrations:read in at least one     -> 'allowed'
//
// ANY, not ALL: each team may see who has access to ITS data, even when the
// integration also reaches teams the caller is not in.
// ---------------------------------------------------------------------------
export type ReadAccess = 'allowed' | 'forbidden' | 'not_found';

export function checkReadAccess(memberships: Membership[], grantedTeamIds: string[]): ReadAccess {
  const granted = new Set(grantedTeamIds);
  const shared = memberships.filter((m) => granted.has(m.teamId));
  if (shared.length === 0) return 'not_found';
  return shared.some((m) => m.permissions.includes('integrations:read')) ? 'allowed' : 'forbidden';
}

// ---------------------------------------------------------------------------
// Who may ROTATE an integration's secret (DESIGN.md §4.4, A4):
// integrations:rotate in EVERY team the integration has a grant on.
//
//   member of no granted team       -> 'not_found' (404, same as detail)
//   missing rotate in ANY granted
//   team (or not a member of it)    -> 'denied' + that team (403)
//   rotate in every granted team    -> 'allowed'
//
// ALL, not ANY: the new secret works for every team. If a Beta-only owner
// could rotate ERP Sync, they would receive a working key to Alpha's orders.
// ---------------------------------------------------------------------------
export type RotateAccess = { result: 'allowed' } | { result: 'not_found' } | { result: 'denied'; teamId: string };

export function checkRotatePolicy(memberships: Membership[], grantedTeamIds: string[]): RotateAccess {
  const byTeam = new Map(memberships.map((m) => [m.teamId, m]));
  if (!grantedTeamIds.some((t) => byTeam.has(t))) return { result: 'not_found' };

  for (const teamId of grantedTeamIds) {
    if (!byTeam.get(teamId)?.permissions.includes('integrations:rotate')) return { result: 'denied', teamId };
  }
  return { result: 'allowed' };
}

// ---------------------------------------------------------------------------
// Who may REVOKE an integration (DESIGN.md §4.4, A4):
// integrations:revoke in ANY team the integration has a grant on.
//
//   member of no granted team          -> 'not_found' (404, same as detail)
//   member, but revoke in none of them -> 'denied'    (403)
//   revoke in at least one             -> 'allowed'
//
// ANY, not ALL: revoking only REMOVES access. If ERP Sync is misbehaving in
// Beta, Beta's owner must be able to pull the plug without asking Alpha.
// (Compare rotate, which HANDS OUT access to every team and so needs ALL.)
// ---------------------------------------------------------------------------
export type RevokeAccess = 'allowed' | 'denied' | 'not_found';

export function checkRevokePolicy(memberships: Membership[], grantedTeamIds: string[]): RevokeAccess {
  const granted = new Set(grantedTeamIds);
  const shared = memberships.filter((m) => granted.has(m.teamId));
  if (shared.length === 0) return 'not_found';
  return shared.some((m) => m.permissions.includes('integrations:revoke')) ? 'allowed' : 'denied';
}
