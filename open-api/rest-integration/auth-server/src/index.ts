// Entry point: start the HTTP server, and stop cleanly on Ctrl+C / docker stop.
import { createApp } from './app.js';
import { config } from './config.js';
import { pool } from './db.js';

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
