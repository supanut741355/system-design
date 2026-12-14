// The orders API (DESIGN.md §7.4). Every route:
//   authenticateIntegration (app.ts) -> teamGuard -> requirePermission(p) -> handler
// and every handler uses currentTeam(req).id, the VERIFIED team, in its SQL.
//
//   GET  /v1/teams/:teamId/orders                     orders:read    ?status=pending&limit=50
//   GET  /v1/teams/:teamId/orders/:orderId            orders:read
//   POST /v1/teams/:teamId/orders                     orders:write   { customer_name, total_amount }
//   POST /v1/teams/:teamId/orders/:orderId/cancel     orders:cancel
import express, { Router } from 'express';
import { currentIntegration } from '../auth/authenticate.js';
import { currentTeam, requirePermission, teamGuard } from '../auth/team-guard.js';
import { HttpProblem } from '../lib/problem.js';
import { cancelPendingOrder, findOrder, insertOrder, listOrders, type OrderRow } from './repo.js';
import { CreateOrderBody, ListOrdersQuery } from './schemas.js';

export const ordersRouter = Router();

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** A malformed id and an id from another team get the SAME 404 as a missing one. */
const orderNotFound = () => new HttpProblem(404, 'order_not_found', 'No such order in this team');

function orderIdParam(raw: unknown): string {
  const id = String(raw).toLowerCase();
  if (!UUID.test(id)) throw orderNotFound();
  return id;
}

function toOrder(row: OrderRow) {
  return {
    id: row.id,
    number: row.number,
    customer_name: row.customer_name,
    total_amount: row.total_amount,
    status: row.status,
    created_by_integration_id: row.created_by_integration_id,
    created_at: row.created_at,
    cancelled_at: row.cancelled_at,
  };
}

function validationProblem(issues: { path: PropertyKey[]; message: string; code: string; keys?: string[] }[]) {
  return new HttpProblem(400, 'validation_failed', 'The request is not valid', {
    errors: issues.map((i) => ({
      field: [...i.path, ...(i.code === 'unrecognized_keys' ? (i.keys ?? []) : [])].join('.') || '(body)',
      message: i.message,
    })),
  });
}

ordersRouter.get('/teams/:teamId/orders', teamGuard, requirePermission('orders:read'), async (req, res) => {
  const query = ListOrdersQuery.safeParse(req.query);
  if (!query.success) throw validationProblem(query.error.issues);
  const rows = await listOrders(currentTeam(req).id, query.data);
  res.json({ orders: rows.map(toOrder) });
});

ordersRouter.get('/teams/:teamId/orders/:orderId', teamGuard, requirePermission('orders:read'), async (req, res) => {
  const row = await findOrder(currentTeam(req).id, orderIdParam(req.params.orderId));
  if (!row) throw orderNotFound();
  res.json(toOrder(row));
});

ordersRouter.post(
  '/teams/:teamId/orders',
  teamGuard,
  requirePermission('orders:write'),
  express.json({ limit: '10kb' }), // parse only after the token, team and permission checks
  async (req, res) => {
    const body = CreateOrderBody.safeParse(req.body ?? {});
    if (!body.success) throw validationProblem(body.error.issues);
    const team = currentTeam(req);
    const row = await insertOrder(team.id, body.data, currentIntegration(req).id);
    res.status(201).location(`/v1/teams/${team.id}/orders/${row.id}`).json(toOrder(row));
  },
);

// pending -> cancelled. Cancelling an already-cancelled order is a no-op that
// returns 200 (safe for a client to retry after a timeout). A paid order can't
// be cancelled here: 409.
ordersRouter.post('/teams/:teamId/orders/:orderId/cancel', teamGuard, requirePermission('orders:cancel'), async (req, res) => {
  const teamId = currentTeam(req).id;
  const orderId = orderIdParam(req.params.orderId);

  const cancelled = await cancelPendingOrder(teamId, orderId);
  if (cancelled) return void res.json(toOrder(cancelled));

  // Not pending: find out why (same team scoping as everywhere).
  const row = await findOrder(teamId, orderId);
  if (!row) throw orderNotFound();
  if (row.status === 'cancelled') return void res.json(toOrder(row));
  throw new HttpProblem(409, 'order_not_cancellable', `A ${row.status} order cannot be cancelled`, { status: row.status });
});
