// SQL for the team endpoints. Every query is scoped by team_id: the route has
// already checked that the caller is a member of that team.
// Reads use the pool. Writes take the transaction's client (see withTransaction).
import type pg from 'pg';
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

// ---------------------------------------------------------------------------
// Writes (step 10). Each takes the client of the caller's transaction.
// ---------------------------------------------------------------------------

/**
 * One member, with their row LOCKED until the transaction ends (FOR UPDATE OF m).
 * A second, concurrent role change for the same member waits here, then reads
 * the committed role, so the audit's "before" is always the real before.
 */
export async function lockMember(client: pg.PoolClient, teamId: string, userId: string): Promise<MemberRow | undefined> {
  const { rows } = await client.query<MemberRow>(
    `SELECT u.id, u.name, u.email, m.role,
            t.primary_owner_user_id = m.user_id AS is_primary_owner,
            m.created_at AS joined_at
     FROM team_members m
     JOIN users u ON u.id = m.user_id
     JOIN teams t ON t.id = m.team_id
     WHERE m.team_id = $1 AND m.user_id = $2
     FOR UPDATE OF m`,
    [teamId, userId],
  );
  return rows[0];
}

export async function updateMemberRole(client: pg.PoolClient, teamId: string, userId: string, role: string) {
  // The team_members_protect_primary_owner trigger refuses to make the primary
  // owner anything but 'owner': a DB-level backstop behind the route's checks.
  await client.query('UPDATE team_members SET role = $3 WHERE team_id = $1 AND user_id = $2', [teamId, userId, role]);
}

/**
 * Locks the team row: role edits in ONE team run one at a time, so two
 * primary-owner tabs saving at once can't interleave their DELETE + INSERT.
 */
export async function lockTeam(client: pg.PoolClient, teamId: string): Promise<void> {
  await client.query('SELECT 1 FROM teams WHERE id = $1 FOR UPDATE', [teamId]);
}

export async function getRolePermissions(client: pg.PoolClient, teamId: string, role: string): Promise<string[]> {
  const { rows } = await client.query<{ permission: string }>(
    'SELECT permission FROM team_role_permissions WHERE team_id = $1 AND role = $2 ORDER BY permission',
    [teamId, role],
  );
  return rows.map((r) => r.permission);
}

/** The keys that are NOT in the permission catalog. */
export async function findUnknownPermissions(client: pg.PoolClient, keys: string[]): Promise<string[]> {
  const { rows } = await client.query<{ key: string }>(
    `SELECT k AS key FROM unnest($1::text[]) AS k
     WHERE NOT EXISTS (SELECT 1 FROM permissions p WHERE p.key = k)
     ORDER BY k`,
    [keys],
  );
  return rows.map((r) => r.key);
}

/** Replaces the role's WHOLE permission set in this team (PUT semantics). */
export async function replaceRolePermissions(client: pg.PoolClient, teamId: string, role: string, keys: string[]) {
  await client.query('DELETE FROM team_role_permissions WHERE team_id = $1 AND role = $2', [teamId, role]);
  await client.query(
    `INSERT INTO team_role_permissions (team_id, role, permission)
     SELECT $1, $2, unnest($3::text[])`,
    [teamId, role, keys],
  );
}
