// Entry point: start the HTTP server, warm the JWKS cache, stop cleanly.
import { createApp } from './app.js';
import { keyResolver } from './auth/authenticate.js';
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
});

function shutdown(signal: string) {
  console.log(`${signal} received, shutting down`);
  server.close(async () => {
    await pool.end();
    process.exit(0);
  });
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
