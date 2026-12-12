// GET /health: "is the process up, and can it reach its database?"
// Used by people (curl) and by load balancers / docker healthchecks.
import { Router } from 'express';
import { pool } from '../../db.js';
import { HttpProblem } from '../../lib/problem.js';

export const healthRouter = Router();

healthRouter.get('/health', async (_req, res) => {
  const started = performance.now();
  try {
    await pool.query('SELECT 1');
  } catch {
    // Thrown inside an async handler: Express 5 passes it to the error handler.
    throw new HttpProblem(503, 'database_unavailable', 'auth_db is not reachable');
  }
  res.json({
    status: 'ok',
    db: 'ok',
    db_latency_ms: Math.round(performance.now() - started),
  });
});
