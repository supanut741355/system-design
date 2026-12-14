// Team governance policy (DESIGN.md §4.5).
//
// "Only the primary owner" is checked as  teams.primary_owner_user_id = caller,
// NOT as a permission. If it were a permission (say roles:update), the primary
// owner could add it to the owner role, and then "only the primary owner"
// would no longer be true. Nothing in team_role_permissions can grant it.
//
// Runs AFTER requireTeamMember, so the order of answers is:
//   not a member                -> 404 (from requireTeamMember)
//   member, not primary owner   -> 403 primary_owner_required (+ a 'denied' audit row)
import type { RequestHandler } from 'express';
import { writeDeniedAudit } from '../../lib/audit.js';
import { HttpProblem } from '../../lib/problem.js';
import { currentUser } from '../../middleware/authenticate-user.js';
import { currentMembership } from '../../middleware/require-team-member.js';

export function requirePrimaryOwner(action: string): RequestHandler {
  return async (req, _res, next) => {
    const membership = currentMembership(req);
    if (!membership.isPrimaryOwner) {
      await writeDeniedAudit({
        actorType: 'user',
        actorId: currentUser(req).id,
        action,
        teamIds: [membership.teamId],
        // actor_role = the CALLER's role (not a role they asked for)
        metadata: { reason: 'primary_owner_required', actor_role: membership.role, path: req.originalUrl },
      });
      throw new HttpProblem(403, 'primary_owner_required', 'Only the primary owner of this team can do this');
    }
    next();
  };
}
