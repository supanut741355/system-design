// One connection pool for the whole process, to order_db ONLY.
// (order-service has no credentials for auth_db: DESIGN.md §3.)
import pg from 'pg';
import { config } from './config.js';

export const pool = new pg.Pool({
  connectionString: config.databaseUrl,
  max: 10,
  connectionTimeoutMillis: 2_000, // fail fast when the database is down, don't hang
  idleTimeoutMillis: 30_000,
});

// Without this listener a broken idle connection would crash the process.
pool.on('error', (err) => {
  console.error('[db] idle connection error:', err.message);
});
