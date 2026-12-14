// The tenant boundary for every /v1/teams/:teamId/... route (DESIGN.md §4.5).
// Runs AFTER authenticateUser.
//
//   caller is a member of :teamId  -> req.membership = role, primary owner?, effective permissions
//   anything else                  -> 404 team_not_found
//
// "Anything else" covers three cases on purpose, with the SAME answer:
//   - the team exists but the caller isn't in it
//   - no team has this id
//   - the id isn't even a UUID
// A 403 for the first case would confirm "this team exists, you're just not
// in it", letting outsiders probe for team ids. 404 tells them nothing.
//
// Later guards (permission checks, primary-owner checks) read req.membership,
// so they run on members only: non-member 404 first, member-without-right 403.
import type { Request, RequestHandler } from 'express';
import { getMembership, type Membership } from '../lib/permissions.js';
import { HttpProblem } from '../lib/problem.js';
import { isUuid } from '../lib/validate.js';
import { currentUser } from './authenticate-user.js';

declare global {
  namespace Express {
    interface Request {
      membership?: Membership;
    }
  }
}

export const requireTeamMember: RequestHandler = async (req, _res, next) => {
  const { teamId } = req.params;
  const membership = isUuid(teamId) ? await getMembership(currentUser(req).id, teamId) : undefined;
  if (!membership) {
    throw new HttpProblem(404, 'team_not_found', 'Team not found');
  }
  req.membership = membership;
  next();
};

/** For route handlers behind requireTeamMember: the caller's membership in :teamId. */
export function currentMembership(req: Request): Membership {
  if (!req.membership) throw new Error('currentMembership() used on a route without requireTeamMember');
  return req.membership;
}
