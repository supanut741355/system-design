// SQL for integrations. Writes take the client of the caller's transaction.
import type pg from 'pg';
import { pool } from '../../db.js';
import type { GrantInput } from './schemas.js';

/** kind ('management' | 'api') of each key that exists in the catalog. */
export async function findPermissionKinds(keys: string[]): Promise<Map<string, string>> {
  const { rows } = await pool.query<{ key: string; kind: string }>(
    'SELECT key, kind FROM permissions WHERE key = ANY($1::text[])',
    [keys],
  );
  return new Map(rows.map((r) => [r.key, r.kind]));
}

export interface IntegrationRow {
  id: string;
  client_id: string;
  name: string;
  status: 'active' | 'revoked';
  created_at: Date;
}

export async function insertIntegration(
  client: pg.PoolClient,
  values: { clientId: string; name: string; createdBy: string },
): Promise<IntegrationRow> {
  const { rows } = await client.query<IntegrationRow>(
    `INSERT INTO integrations (client_id, name, created_by)
     VALUES ($1, $2, $3)
     RETURNING id, client_id, name, status, created_at`,
    [values.clientId, values.name, values.createdBy],
  );
  return rows[0]!;
}

/** One row per (team, permission). These rows are never updated or deleted (DB trigger). */
export async function insertGrants(client: pg.PoolClient, integrationId: string, grants: GrantInput[]) {
  const teamIds = grants.flatMap((g) => g.permissions.map(() => g.team_id));
  const permissions = grants.flatMap((g) => g.permissions);
  // unnest of two arrays of the same length walks them side by side: one row per pair
  await client.query(
    `INSERT INTO integration_grants (integration_id, team_id, permission)
     SELECT $1, t, p FROM unnest($2::uuid[], $3::text[]) AS g(t, p)`,
    [integrationId, teamIds, permissions],
  );
}

export async function insertSecret(
  client: pg.PoolClient,
  values: { integrationId: string; secretHash: string; secretHint: string; createdBy: string },
) {
  await client.query(
    `INSERT INTO integration_secrets (integration_id, secret_hash, secret_hint, created_by)
     VALUES ($1, $2, $3, $4)`,
    [values.integrationId, values.secretHash, values.secretHint, values.createdBy],
  );
}

// ---------------------------------------------------------------------------
// Rotate (step 17). All inside the caller's transaction.
// ---------------------------------------------------------------------------

/**
 * Locks the integration row until the transaction ends. A concurrent rotate
 * (or, from step 18, revoke) of the SAME integration waits here, so two rotations
 * can't both turn "current" into "grace" and insert two current secrets.
 */
export async function lockIntegration(
  client: pg.PoolClient,
  id: string,
): Promise<{ status: 'active' | 'revoked'; tokens_valid_after: Date | null } | undefined> {
  const { rows } = await client.query<{ status: 'active' | 'revoked'; tokens_valid_after: Date | null }>(
    'SELECT status, tokens_valid_after FROM integrations WHERE id = $1 FOR UPDATE',
    [id],
  );
  return rows[0];
}

export interface RotatedOut {
  previous: { hint: string; expires_at: Date } | undefined; // the old current secret
  expiredGraceHints: string[]; // secrets that were already in grace: they die now
}

/**
 * Moves the existing secrets along (DESIGN.md §5 state diagram):
 *   in grace -> expired now          (so at most 2 are ever valid)
 *   current  -> grace until now + grace_period   (grace 0: expired now)
 * now() is the transaction's start time, the same in both statements.
 */
export async function rotateOutSecrets(client: pg.PoolClient, integrationId: string, graceSeconds: number): Promise<RotatedOut> {
  const grace = await client.query<{ secret_hint: string }>(
    `UPDATE integration_secrets SET expires_at = now()
     WHERE integration_id = $1 AND revoked_at IS NULL AND expires_at > now()
     RETURNING secret_hint`,
    [integrationId],
  );
  const current = await client.query<{ secret_hint: string; expires_at: Date }>(
    `UPDATE integration_secrets SET expires_at = now() + make_interval(secs => $2)
     WHERE integration_id = $1 AND revoked_at IS NULL AND expires_at IS NULL
     RETURNING secret_hint, expires_at`,
    [integrationId, graceSeconds],
  );
  const prev = current.rows[0];
  return {
    previous: prev && { hint: prev.secret_hint, expires_at: prev.expires_at },
    expiredGraceHints: grace.rows.map((r) => r.secret_hint),
  };
}

/** Access tokens issued at or before this moment are no longer accepted (§8.4). */
export async function setTokensValidAfter(client: pg.PoolClient, integrationId: string): Promise<Date> {
  const { rows } = await client.query<{ tokens_valid_after: Date }>(
    'UPDATE integrations SET tokens_valid_after = now() WHERE id = $1 RETURNING tokens_valid_after',
    [integrationId],
  );
  return rows[0]!.tokens_valid_after;
}

// ---------------------------------------------------------------------------
// Revoke (step 18). Inside the caller's transaction, after lockIntegration.
// ---------------------------------------------------------------------------

/**
 * active -> revoked, in ONE update: the integrations_revoked_is_final trigger
 * refuses any later change to a revoked row. tokens_valid_after = now() makes
 * order-service refuse every token issued so far (step 19).
 */
export async function markRevoked(
  client: pg.PoolClient,
  values: { integrationId: string; revokedBy: string; reason: string | null },
): Promise<{ revoked_at: Date; tokens_valid_after: Date }> {
  const { rows } = await client.query<{ revoked_at: Date; tokens_valid_after: Date }>(
    `UPDATE integrations
     SET status = 'revoked', revoked_at = now(), revoked_by = $2, revoke_reason = $3, tokens_valid_after = now()
     WHERE id = $1
     RETURNING revoked_at, tokens_valid_after`,
    [values.integrationId, values.revokedBy, values.reason],
  );
  return rows[0]!;
}

/** The still-valid secrets (current + grace) become revoked. Expired ones keep their history. */
export async function revokeValidSecrets(client: pg.PoolClient, integrationId: string): Promise<string[]> {
  const { rows } = await client.query<{ secret_hint: string }>(
    `UPDATE integration_secrets SET revoked_at = now()
     WHERE integration_id = $1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())
     RETURNING secret_hint`,
    [integrationId],
  );
  return rows.map((r) => r.secret_hint);
}

// ---------------------------------------------------------------------------
// Reads (step 13)
// ---------------------------------------------------------------------------

export interface GrantView {
  team_id: string;
  team_name: string;
  permissions: string[];
}

export interface IntegrationSummaryRow extends IntegrationRow {
  created_by: { id: string; name: string };
  revoked: { at: string; by: { id: string; name: string }; reason: string | null } | null;
  grants: GrantView[]; // ALL teams it reaches, not only the caller's (see integrations.route.ts)
}

// One shape for list and detail. json_agg builds each integration's grants as
// [{ team_id, team_name, permissions: [...] }], one entry per team.
const SUMMARY_SELECT = `
  SELECT i.id, i.client_id, i.name, i.status, i.created_at,
         json_build_object('id', cu.id, 'name', cu.name) AS created_by,
         CASE WHEN i.status = 'revoked' THEN json_build_object(
           'at', i.revoked_at,
           'by', json_build_object('id', ru.id, 'name', ru.name),
           'reason', i.revoke_reason)
         END AS revoked,
         COALESCE((
           SELECT json_agg(json_build_object('team_id', g.team_id, 'team_name', t.name, 'permissions', g.permissions)
                           ORDER BY t.name)
           FROM (SELECT team_id, array_agg(permission ORDER BY permission) AS permissions
                 FROM integration_grants
                 WHERE integration_id = i.id
                 GROUP BY team_id) g
           JOIN teams t ON t.id = g.team_id
         ), '[]') AS grants
  FROM integrations i
  JOIN users cu ON cu.id = i.created_by
  LEFT JOIN users ru ON ru.id = i.revoked_by`;

/** Integrations with a grant on this team, newest first. */
export async function listTeamIntegrations(teamId: string): Promise<IntegrationSummaryRow[]> {
  const { rows } = await pool.query<IntegrationSummaryRow>(
    `${SUMMARY_SELECT}
     WHERE EXISTS (SELECT 1 FROM integration_grants x WHERE x.integration_id = i.id AND x.team_id = $1)
     ORDER BY i.created_at DESC`,
    [teamId],
  );
  return rows;
}

export async function findIntegration(id: string): Promise<IntegrationSummaryRow | undefined> {
  const { rows } = await pool.query<IntegrationSummaryRow>(`${SUMMARY_SELECT} WHERE i.id = $1`, [id]);
  return rows[0];
}

export interface SecretView {
  hint: string;
  status: 'current' | 'grace' | 'expired' | 'revoked';
  created_at: Date;
  expires_at: Date | null;
  revoked_at: Date | null;
  last_used_at: Date | null;
}

/**
 * Secret METADATA only. The columns are listed one by one on purpose: never
 * SELECT * here, so secret_hash can't end up in a response by accident.
 * Status follows DESIGN.md §5 ("valid" = current or grace).
 */
export async function listSecrets(integrationId: string): Promise<SecretView[]> {
  const { rows } = await pool.query<SecretView>(
    `SELECT secret_hint AS hint,
            CASE WHEN revoked_at IS NOT NULL THEN 'revoked'
                 WHEN expires_at IS NULL     THEN 'current'
                 WHEN expires_at > now()     THEN 'grace'
                 ELSE 'expired'
            END AS status,
            created_at, expires_at, revoked_at, last_used_at
     FROM integration_secrets
     WHERE integration_id = $1
     ORDER BY created_at DESC`,
    [integrationId],
  );
  return rows;
}
