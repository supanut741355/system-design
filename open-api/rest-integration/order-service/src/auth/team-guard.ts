// Tenant guard + permission guard (DESIGN.md §9, steps 4 and 5).
//
//   GET /v1/teams/:teamId/orders      teamGuard -> requirePermission('orders:read') -> handler
//
// teamGuard:          the team in the URL must be a key of the token's `teams` map,
//                     else 403 team_not_granted. On success req.team holds the
//                     VERIFIED team id: handlers use it in every query, never a
//                     team id from the body or the query string.
// requirePermission:  that team's list must contain the permission,
//                     else 403 insufficient_scope (RFC 6750).
//
// Both are pure lookups in the token: no database, no call to auth-server.
// 403 (not 404) is fine here: the integration can read its own grants in its
// token, so "you have no grant for this team" tells it nothing new.
import type { Request, RequestHandler } from 'express';
import { HttpProblem } from '../lib/problem.js';
import { bearerChallenge } from './verify-token.js';
// (No import of authenticate.ts: it loads config, and the unit tests import this file.)

declare global {
  namespace Express {
    interface Request {
      team?: { id: string; permissions: string[] };
    }
  }
}

export type TeamAccess = 'allowed' | 'team_not_granted' | 'insufficient_scope';

/** The whole decision, as a pure function (unit-tested). */
export function checkTeamAccess(teams: Record<string, string[]>, teamId: string, permission?: string): TeamAccess {
  // Object.hasOwn, not `teams[teamId]`: a path like /teams/__proto__/orders must not
  // find something on Object.prototype.
  if (!Object.hasOwn(teams, teamId)) return 'team_not_granted';
  if (permission !== undefined && !teams[teamId]!.includes(permission)) return 'insufficient_scope';
  return 'allowed';
}

export const teamGuard: RequestHandler = (req, _res, next) => {
  const integration = req.integration;
  if (!integration) throw new Error('teamGuard used on a route without authenticateIntegration');
  const teamId = String(req.params.teamId).toLowerCase(); // token keys are lowercase uuids

  if (checkTeamAccess(integration.teams, teamId) !== 'allowed') {
    throw new HttpProblem(403, 'team_not_granted', 'This integration has no grant for this team', { team_id: teamId }, {
      'WWW-Authenticate': bearerChallenge({ code: 'insufficient_scope', description: 'No grant for this team' }),
    });
  }
  req.team = { id: teamId, permissions: integration.teams[teamId]! };
  next();
};

export function requirePermission(permission: string): RequestHandler {
  return (req, _res, next) => {
    const team = currentTeam(req);
    if (!team.permissions.includes(permission)) {
      throw new HttpProblem(403, 'insufficient_scope', `This integration needs ${permission} in this team`, { team_id: team.id, permission }, {
        'WWW-Authenticate': bearerChallenge({ code: 'insufficient_scope', scope: permission }),
      });
    }
    next();
  };
}

/** For handlers behind teamGuard: the verified team. */
export function currentTeam(req: Request): { id: string; permissions: string[] } {
  if (!req.team) throw new Error('currentTeam() used on a route without teamGuard');
  return req.team;
}
