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
