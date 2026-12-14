// GET /health: "is the process up, and can it reach order_db?"
//
// Deliberately NOT checking auth-server: if auth-server is down, order-service
// keeps verifying tokens with the keys it already has (auth/jwks.ts), so it
// is still healthy. Tying our health to theirs would let one outage restart both.
import { Router } from 'express';
import { pool } from '../db.js';
import { HttpProblem } from '../lib/problem.js';

export const healthRouter = Router();

healthRouter.get('/health', async (_req, res) => {
  const started = performance.now();
  try {
    await pool.query('SELECT 1');
  } catch {
    throw new HttpProblem(503, 'database_unavailable', 'order_db is not reachable');
  }
  res.json({ status: 'ok', db: 'ok', db_latency_ms: Math.round(performance.now() - started) });
});
