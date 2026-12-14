// Team read endpoints (DESIGN.md §7.1). Any MEMBER may read; everyone else
// gets 404 from requireTeamMember. (Mounted under /v1 in app.ts, so the user
// is already authenticated.)
//
//   GET /v1/teams/:teamId          the team, its primary owner, and your own membership
//   GET /v1/teams/:teamId/members  members and their roles
//   GET /v1/teams/:teamId/roles    each role's permissions in this team + the catalog
//
// Step 10 adds the primary-owner-only writes (PATCH member role, PUT role permissions).
import { Router } from 'express';
import { HttpProblem } from '../../lib/problem.js';
import { currentMembership, requireTeamMember } from '../../middleware/require-team-member.js';
import { findTeam, listMembers, listPermissionCatalog, listRolePermissions } from './teams.repo.js';

export const teamsRouter = Router();

teamsRouter.get('/teams/:teamId', requireTeamMember, async (req, res) => {
  const me = currentMembership(req);
  const team = await findTeam(me.teamId);
  // The guard just saw this team, but it could be deleted in between.
  if (!team) throw new HttpProblem(404, 'team_not_found', 'Team not found');

  res.json({
    id: team.id,
    name: team.name,
    created_at: team.created_at.toISOString(),
    primary_owner: { id: team.primary_owner_id, name: team.primary_owner_name, email: team.primary_owner_email },
    // Already loaded by the guard: lets a UI decide what to show on the team page.
    me: { role: me.role, is_primary_owner: me.isPrimaryOwner, permissions: me.permissions },
  });
});

teamsRouter.get('/teams/:teamId/members', requireTeamMember, async (req, res) => {
  const members = await listMembers(currentMembership(req).teamId);
  res.json({
    members: members.map((m) => ({
      user: { id: m.id, name: m.name, email: m.email },
      role: m.role,
      is_primary_owner: m.is_primary_owner,
      joined_at: m.joined_at.toISOString(),
    })),
  });
});

teamsRouter.get('/teams/:teamId/roles', requireTeamMember, async (req, res) => {
  const [roles, catalog] = await Promise.all([
    listRolePermissions(currentMembership(req).teamId),
    listPermissionCatalog(),
  ]);
  res.json({
    // What each role holds in this team. The primary owner is not a role:
    // they always hold the whole catalog, whatever the owner role holds (§4.5).
    roles,
    // Everything a role COULD hold, so a UI can draw the matrix with checkboxes.
    catalog,
  });
});
