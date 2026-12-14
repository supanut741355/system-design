// Writes one row to audit_logs (append-only: a DB trigger refuses UPDATE and
// DELETE). DESIGN.md A11: record who did what, and denied attempts too.
//
// Pass the transaction's client for a successful change, so the change and its
// audit row commit (or roll back) TOGETHER: no change without a trail, and no
// trail for a change that didn't happen. A denied attempt has no transaction,
// so it uses the pool.
import type pg from 'pg';
import { pool } from '../db.js';

export interface AuditEntry {
  actorType: 'user' | 'integration' | 'system';
  actorId: string | null;
  action: string; // e.g. team.role_permissions_changed
  outcome?: 'success' | 'denied';
  integrationId?: string;
  teamIds: string[]; // lets each team see its own history (GIN-indexed)
  metadata?: Record<string, unknown>; // details: before/after, reason... NEVER secrets
}

export async function writeAudit(db: pg.Pool | pg.PoolClient, entry: AuditEntry): Promise<void> {
  await db.query(
    `INSERT INTO audit_logs (actor_type, actor_id, action, outcome, integration_id, team_ids, metadata)
     VALUES ($1, $2, $3, $4, $5, $6, $7)`,
    [
      entry.actorType,
      entry.actorId,
      entry.action,
      entry.outcome ?? 'success',
      entry.integrationId ?? null,
      entry.teamIds,
      entry.metadata ?? {},
    ],
  );
}

/** For denied attempts, outside any transaction. */
export function writeDeniedAudit(entry: Omit<AuditEntry, 'outcome'>): Promise<void> {
  return writeAudit(pool, { ...entry, outcome: 'denied' });
}
