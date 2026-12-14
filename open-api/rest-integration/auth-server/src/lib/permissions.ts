// Effective permissions (DESIGN.md §4.1), read from the DB on EVERY request:
//
//   user is team.primary_owner   -> every permission in the catalog
//   member with role R           -> team_role_permissions(team, R)
//   not a member                 -> nothing (no row)
//
// Nothing about roles is stored in the user JWT, so when the primary owner
// edits a role, members get the new permissions on their very next request.
import { pool } from '../db.js';

export interface Membership {
  teamId: string;
  teamName: string;
  role: string;
  isPrimaryOwner: boolean;
  permissions: string[]; // sorted, no duplicates
}

interface MembershipRow {
  team_id: string;
  team_name: string;
  role: string;
  is_primary_owner: boolean;
  permissions: string[];
}

// Same formula as db/checks/auth_seed.sql. ARRAY(...) gives '{}' (not NULL)
// when a role has no permissions, and UNION removes duplicates.
const MEMBERSHIPS_SQL = `
  SELECT t.id                                 AS team_id,
         t.name                               AS team_name,
         m.role,
         t.primary_owner_user_id = m.user_id  AS is_primary_owner,
         ARRAY(
           SELECT p.key FROM permissions p
           WHERE t.primary_owner_user_id = m.user_id
           UNION
           SELECT trp.permission FROM team_role_permissions trp
           WHERE trp.team_id = m.team_id AND trp.role = m.role
           ORDER BY 1
         )                                    AS permissions
  FROM team_members m
  JOIN teams t ON t.id = m.team_id
  WHERE m.user_id = $1
    AND ($2::uuid IS NULL OR m.team_id = $2::uuid)   -- NULL = every team
  ORDER BY t.name`;

/** Every team the user is a member of, with their effective permissions there. */
export async function listMemberships(userId: string): Promise<Membership[]> {
  const { rows } = await pool.query<MembershipRow>(MEMBERSHIPS_SQL, [userId, null]);
  return rows.map(toMembership);
}

/** The user's membership in ONE team, or undefined when they are not a member. */
export async function getMembership(userId: string, teamId: string): Promise<Membership | undefined> {
  const { rows } = await pool.query<MembershipRow>(MEMBERSHIPS_SQL, [userId, teamId]);
  return rows[0] && toMembership(rows[0]);
}

function toMembership(r: MembershipRow): Membership {
  return {
    teamId: r.team_id,
    teamName: r.team_name,
    role: r.role,
    isPrimaryOwner: r.is_primary_owner,
    permissions: r.permissions,
  };
}
