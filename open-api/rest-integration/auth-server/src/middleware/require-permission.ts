// requireTeamPermission('integrations:read'): the caller must hold this
// permission in :teamId. Runs AFTER requireTeamMember, so:
//   not a member                    -> 404 (requireTeamMember)
//   member without the permission   -> 403 insufficient_team_permission
//   member with it                  -> next()
// Effective permissions were already loaded by requireTeamMember (from the DB,
// on this request), so this check costs no query.
import type { RequestHandler } from 'express';
import { HttpProblem } from '../lib/problem.js';
import { currentMembership } from './require-team-member.js';

export function requireTeamPermission(permission: string): RequestHandler {
  return (req, _res, next) => {
    const membership = currentMembership(req);
    if (!membership.permissions.includes(permission)) {
      throw new HttpProblem(403, 'insufficient_team_permission', `You need ${permission} in this team`, {
        team_id: membership.teamId,
        permission,
      });
    }
    next();
  };
}
