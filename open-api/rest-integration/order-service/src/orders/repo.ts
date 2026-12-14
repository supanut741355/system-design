// SQL for orders. EVERY statement has `team_id = $1`, and $1 is always the
// team from the verified URL (req.team). Lookups by id use (team_id, id), so an
// Alpha token asking for a Beta order's id simply finds nothing (IDOR blocked,
// DESIGN.md §9 step 6).
import { pool } from '../db.js';
import type { CreateOrderInput } from './schemas.js';

export interface OrderRow {
  id: string;
  number: string;
  customer_name: string;
  total_amount: string; // numeric -> string in pg: no float rounding
  status: 'pending' | 'paid' | 'cancelled';
  created_by_integration_id: string | null;
  created_at: Date;
  cancelled_at: Date | null;
}

// team_id is not returned: the caller already knows it (it's in the URL).
const COLUMNS = `id, number, customer_name, total_amount, status, created_by_integration_id, created_at, cancelled_at`;

export async function listOrders(teamId: string, opts: { status?: string; limit: number }): Promise<OrderRow[]> {
  const { rows } = await pool.query<OrderRow>(
    `SELECT ${COLUMNS} FROM orders
     WHERE team_id = $1 AND ($2::text IS NULL OR status = $2)
     ORDER BY created_at DESC, id DESC
     LIMIT $3`,
    [teamId, opts.status ?? null, opts.limit],
  );
  return rows;
}

export async function findOrder(teamId: string, orderId: string): Promise<OrderRow | undefined> {
  const { rows } = await pool.query<OrderRow>(`SELECT ${COLUMNS} FROM orders WHERE team_id = $1 AND id = $2`, [teamId, orderId]);
  return rows[0];
}

/** The number (ORD-0004) comes from the per-team counter trigger in db/order/01_schema.sql. */
export async function insertOrder(teamId: string, input: CreateOrderInput, integrationId: string): Promise<OrderRow> {
  const { rows } = await pool.query<OrderRow>(
    `INSERT INTO orders (team_id, customer_name, total_amount, created_by_integration_id)
     VALUES ($1, $2, $3, $4)
     RETURNING ${COLUMNS}`,
    [teamId, input.customer_name, input.total_amount, integrationId],
  );
  return rows[0]!;
}

/**
 * pending -> cancelled, in ONE conditional UPDATE: two cancels racing can't both
 * "win", and a payment landing at the same moment can't be overwritten.
 * Returns the updated row, or undefined if the order wasn't pending.
 */
export async function cancelPendingOrder(teamId: string, orderId: string): Promise<OrderRow | undefined> {
  const { rows } = await pool.query<OrderRow>(
    `UPDATE orders SET status = 'cancelled', cancelled_at = now()
     WHERE team_id = $1 AND id = $2 AND status = 'pending'
     RETURNING ${COLUMNS}`,
    [teamId, orderId],
  );
  return rows[0];
}
