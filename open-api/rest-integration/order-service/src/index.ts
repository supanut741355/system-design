// Entry point: start the HTTP server, warm the JWKS cache, poll the revocation feed, stop cleanly.
import { createApp } from './app.js';
import { keyResolver, revocations } from './auth/authenticate.js';
import { config } from './config.js';
import { pool } from './db.js';

const server = createApp().listen(config.port, (err?: Error) => {
  if (err) {
    console.error(`Cannot listen on port ${config.port}: ${err.message}`);
    process.exit(1);
  }
  console.log(`order-service listening on http://localhost:${config.port}, trusting tokens from ${config.issuer}`);
  // Fetch the keys now so the first request doesn't wait for them. If auth-server
  // isn't up yet that's fine: order-service starts anyway and fetches on first use.
  void keyResolver.warmUp().then((result) => console.log(`[jwks] ${result}`));
  // Load the revocation list now, then every REVOCATION_POLL_SECONDS (logs on change).
  revocations.start();
});

function shutdown(signal: string) {
  console.log(`${signal} received, shutting down`);
  revocations.stop();
  server.close(async () => {
    await pool.end();
    process.exit(0);
  });
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
