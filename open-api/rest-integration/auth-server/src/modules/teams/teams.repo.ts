// SQL for the team read endpoints. Every query is scoped by team_id: the
// route has already checked that the caller is a member of that team.
import { pool } from '../../db.js';

export interface TeamRow {
  id: string;
  name: string;
  created_at: Date;
  primary_owner_id: string;
  primary_owner_name: string;
  primary_owner_email: string;
}

export async function findTeam(teamId: string): Promise<TeamRow | undefined> {
  const { rows } = await pool.query<TeamRow>(
    `SELECT t.id, t.name, t.created_at,
            u.id AS primary_owner_id, u.name AS primary_owner_name, u.email AS primary_owner_email
     FROM teams t
     JOIN users u ON u.id = t.primary_owner_user_id
     WHERE t.id = $1`,
    [teamId],
  );
  return rows[0];
}

export interface MemberRow {
  id: string;
  name: string;
  email: string;
  role: string;
  is_primary_owner: boolean;
  joined_at: Date;
}

export async function listMembers(teamId: string): Promise<MemberRow[]> {
  const { rows } = await pool.query<MemberRow>(
    `SELECT u.id, u.name, u.email, m.role,
            t.primary_owner_user_id = m.user_id AS is_primary_owner,
            m.created_at AS joined_at
     FROM team_members m
     JOIN users u ON u.id = m.user_id
     JOIN teams t ON t.id = m.team_id
     WHERE m.team_id = $1
     ORDER BY is_primary_owner DESC, u.name  -- primary owner first`,
    [teamId],
  );
  return rows;
}

export interface RolePermissionsRow {
  role: string;
  permissions: string[];
}

/** Every role (even one with no permissions) and what it holds in THIS team. */
export async function listRolePermissions(teamId: string): Promise<RolePermissionsRow[]> {
  const { rows } = await pool.query<RolePermissionsRow>(
    `SELECT r.name AS role,
            ARRAY(
              SELECT trp.permission FROM team_role_permissions trp
              WHERE trp.team_id = $1 AND trp.role = r.name
              ORDER BY 1
            ) AS permissions
     FROM roles r
     ORDER BY r.name = 'owner' DESC, r.name  -- owner, then admin`,
    [teamId],
  );
  return rows;
}

export interface PermissionRow {
  key: string;
  kind: 'management' | 'api';
  description: string;
}

/** The platform-wide permission catalog (seed data, the same for every team). */
export async function listPermissionCatalog(): Promise<PermissionRow[]> {
  const { rows } = await pool.query<PermissionRow>(
    'SELECT key, kind, description FROM permissions ORDER BY kind DESC, key', // management, then api
  );
  return rows;
}
