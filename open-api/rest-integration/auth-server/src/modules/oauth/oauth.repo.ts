// SQL for POST /oauth/token.
import { pool } from '../../db.js';

export interface ActiveClient {
  integrationId: string;
  clientId: string;
  secrets: { id: string; secretHash: string }[]; // VALID secrets only: current + in grace (0-2)
  tokensValidAfter: Date | null; // set by rotate with grace 0 (and revoke)
}

/**
 * The integration with this client_id IF it is active, with its valid secrets
 * (DESIGN.md §5: revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())).
 * A revoked integration is simply "not found": the caller can't tell the difference.
 */
export async function findActiveClient(clientId: string): Promise<ActiveClient | undefined> {
  const { rows } = await pool.query<{ id: string; client_id: string; tokens_valid_after: Date | null; secrets: ActiveClient['secrets'] }>(
    `SELECT i.id, i.client_id, i.tokens_valid_after,
            COALESCE(json_agg(json_build_object('id', s.id, 'secretHash', s.secret_hash))
                     FILTER (WHERE s.id IS NOT NULL), '[]') AS secrets
     FROM integrations i
     LEFT JOIN integration_secrets s
            ON s.integration_id = i.id
           AND s.revoked_at IS NULL
           AND (s.expires_at IS NULL OR s.expires_at > now())
     WHERE i.client_id = $1 AND i.status = 'active'
     GROUP BY i.id`,
    [clientId],
  );
  const row = rows[0];
  return row && { integrationId: row.id, clientId: row.client_id, secrets: row.secrets, tokensValidAfter: row.tokens_valid_after };
}

/** { teamId: [permissions] } straight from integration_grants, the only source of truth. */
export async function loadGrants(integrationId: string): Promise<Record<string, string[]>> {
  const { rows } = await pool.query<{ team_id: string; permissions: string[] }>(
    `SELECT team_id, array_agg(permission ORDER BY permission) AS permissions
     FROM integration_grants
     WHERE integration_id = $1
     GROUP BY team_id
     ORDER BY team_id`,
    [integrationId],
  );
  return Object.fromEntries(rows.map((r) => [r.team_id, r.permissions]));
}

/** Usage tracking, shown in the integration detail (step 13). */
export async function touchSecret(secretId: string): Promise<void> {
  await pool.query('UPDATE integration_secrets SET last_used_at = now() WHERE id = $1', [secretId]);
}
