// Entry point: load the signing key, start the HTTP server,
// and stop cleanly on Ctrl+C / docker stop.
import { createApp } from './app.js';
import { config } from './config.js';
import { pool } from './db.js';
import { loadSigningKey } from './signing/signing-keys.js';

// auth-server's whole job is signing tokens: without a key it must not start.
// (A process manager / docker restart policy will retry once auth_db is up.)
try {
  const key = await loadSigningKey();
  console.log(`${key.created ? 'created a new' : 'loaded the'} signing key, kid=${key.kid}`);
} catch (err) {
  console.error(`Cannot load the signing key (is auth_db up?): ${describe(err)}`);
  await pool.end();
  process.exit(1);
}

// "localhost" resolves to both ::1 and 127.0.0.1. When both connections fail,
// Node throws an AggregateError whose own message is EMPTY: show the inner ones.
function describe(err: unknown): string {
  if (err instanceof AggregateError) return err.errors.map(describe).join('; ');
  if (err instanceof Error) return err.message || err.name;
  return String(err);
}

const server = createApp().listen(config.port, (err?: Error) => {
  // Express 5 passes listen errors (e.g. port already in use) to this callback.
  if (err) {
    console.error(`Cannot listen on port ${config.port}: ${err.message}`);
    process.exit(1);
  }
  console.log(`auth-server listening on http://localhost:${config.port}`);
});

// Graceful shutdown: stop accepting new requests, let in-flight ones finish,
// then close the database pool and exit.
function shutdown(signal: string) {
  console.log(`${signal} received, shutting down`);
  server.close(async () => {
    await pool.end();
    process.exit(0);
  });
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
