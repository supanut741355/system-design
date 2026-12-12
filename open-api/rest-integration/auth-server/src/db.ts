// One connection pool for the whole process.
// Each query borrows a connection from the pool and gives it back afterwards.
import pg from 'pg';
import { config } from './config.js';

export const pool = new pg.Pool({
  connectionString: config.databaseUrl,
  max: 10,
  connectionTimeoutMillis: 2_000, // fail fast when the database is down, don't hang
  idleTimeoutMillis: 30_000,
});

// An idle connection can break (e.g. Postgres restarts). Without this listener
// the 'error' event would be unhandled and crash the process.
pool.on('error', (err) => {
  console.error('[db] idle connection error:', err.message);
});
