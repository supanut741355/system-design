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

/**
 * Runs `work` inside ONE transaction on ONE connection:
 *   BEGIN -> work(client) -> COMMIT, or ROLLBACK if anything throws.
 * Every query that must succeed or fail together goes through `client`
 * (never `pool`, which could pick a different connection, outside the transaction).
 */
export async function withTransaction<T>(work: (client: pg.PoolClient) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await work(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {}); // keep the original error
    throw err;
  } finally {
    client.release();
  }
}
