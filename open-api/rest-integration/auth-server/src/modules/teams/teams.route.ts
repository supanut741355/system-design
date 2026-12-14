// Team endpoints (DESIGN.md §4.5, §7.1). Mounted under /v1 in app.ts, so the
// user is already authenticated (and POST/PUT/PATCH passed the CSRF check).
//
// Any MEMBER may read (everyone else gets 404 from requireTeamMember):
//   GET   /v1/teams/:teamId                          the team, its primary owner, your own membership
//   GET   /v1/teams/:teamId/members                  members and their roles
//   GET   /v1/teams/:teamId/roles                    each role's permissions in this team + the catalog
//
// Only the PRIMARY OWNER may write (other members get 403 from requirePrimaryOwner):
//   PATCH /v1/teams/:teamId/members/:userId          { "role": "owner" | "admin" }
//   PUT   /v1/teams/:teamId/roles/:role/permissions  { "permissions": [...] }  (replaces the whole set)
//
// Writes never touch existing integrations: their grants are a snapshot (§4.4).
import { Router } from 'express';
import { z } from 'zod';
import { withTransaction } from '../../db.js';
import { writeAudit } from '../../lib/audit.js';
import { HttpProblem } from '../../lib/problem.js';
import { isUuid, parseBody } from '../../lib/validate.js';
import { currentUser } from '../../middleware/authenticate-user.js';
import { currentMembership, requireTeamMember } from '../../middleware/require-team-member.js';
import { requirePrimaryOwner } from './policy.js';
import {
  findTeam,
  findUnknownPermissions,
  getRolePermissions,
  listMembers,
  listPermissionCatalog,
  listRolePermissions,
  lockMember,
  lockTeam,
  replaceRolePermissions,
  updateMemberRole,
} from './teams.repo.js';

// Roles are fixed by the platform (seed data); only their permission sets change.
const ROLES = ['owner', 'admin'] as const;
type Role = (typeof ROLES)[number];
const isRole = (value: unknown): value is Role => ROLES.includes(value as Role);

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

// ---------------------------------------------------------------------------
// Primary-owner writes
// ---------------------------------------------------------------------------

const ChangeRoleBody = z.object({ role: z.enum(ROLES) });

teamsRouter.patch(
  '/teams/:teamId/members/:userId',
  requireTeamMember,
  requirePrimaryOwner('team.member_role_changed'),
  async (req, res) => {
    const me = currentMembership(req);
    const actorId = currentUser(req).id;
    const userId = req.params.userId?.toLowerCase(); // Postgres prints uuids lowercase; compare like it does
    if (!isUuid(userId)) throw new HttpProblem(404, 'member_not_found', 'This user is not a member of the team');

    // The caller IS the primary owner, so this also means "the primary owner
    // can't demote themselves" (the DB trigger would refuse it too).
    if (userId === actorId) {
      throw new HttpProblem(409, 'cannot_change_own_role', 'You cannot change your own role');
    }
    const { role } = parseBody(ChangeRoleBody, req.body);

    const result = await withTransaction(async (client) => {
      const member = await lockMember(client, me.teamId, userId);
      if (!member) throw new HttpProblem(404, 'member_not_found', 'This user is not a member of the team');
      if (member.role === role) return { member, previousRole: member.role, changed: false }; // nothing to do, no audit

      await updateMemberRole(client, me.teamId, userId, role);
      await writeAudit(client, {
        actorType: 'user',
        actorId,
        action: 'team.member_role_changed',
        teamIds: [me.teamId],
        metadata: { user_id: userId, before: member.role, after: role },
      });
      return { member: { ...member, role }, previousRole: member.role, changed: true };
    });

    const m = result.member;
    res.json({
      user: { id: m.id, name: m.name, email: m.email },
      role: m.role,
      previous_role: result.previousRole,
      is_primary_owner: m.is_primary_owner,
      changed: result.changed,
    });
  },
);

const SetPermissionsBody = z.object({
  permissions: z.array(z.string().max(64)).max(100), // [] is allowed: a role may hold nothing
});

teamsRouter.put(
  '/teams/:teamId/roles/:role/permissions',
  requireTeamMember,
  requirePrimaryOwner('team.role_permissions_changed'),
  async (req, res) => {
    const me = currentMembership(req);
    const actorId = currentUser(req).id;
    const { role } = req.params;
    if (!isRole(role)) throw new HttpProblem(404, 'role_not_found', `Roles are: ${ROLES.join(', ')}`);

    const { permissions } = parseBody(SetPermissionsBody, req.body);
    const wanted = [...new Set(permissions)].sort(); // a set: duplicates collapse, order doesn't matter

    const { added, removed } = await withTransaction(async (client) => {
      await lockTeam(client, me.teamId);

      const unknown = await findUnknownPermissions(client, wanted);
      if (unknown.length > 0) {
        throw new HttpProblem(400, 'unknown_permissions', 'Some permissions are not in the catalog', { unknown });
      }

      const before = await getRolePermissions(client, me.teamId, role);
      const added = wanted.filter((p) => !before.includes(p));
      const removed = before.filter((p) => !wanted.includes(p));
      if (added.length === 0 && removed.length === 0) return { added, removed }; // nothing to do, no audit

      await replaceRolePermissions(client, me.teamId, role, wanted);
      await writeAudit(client, {
        actorType: 'user',
        actorId,
        action: 'team.role_permissions_changed',
        teamIds: [me.teamId],
        metadata: { role, before, after: wanted, added, removed },
      });
      return { added, removed };
    });

    res.json({
      role,
      permissions: wanted,
      added,
      removed,
      changed: added.length > 0 || removed.length > 0,
      // Applies on each member's NEXT request (roles aren't in the JWT). The
      // primary owner keeps every permission whatever this set says (§4.5).
    });
  },
);
