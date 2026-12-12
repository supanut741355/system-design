// Builds the Express app: middlewares and routes, in order.
// Kept separate from index.ts (which only starts the server) so later steps
// can add routes here without touching startup / shutdown.
import express, { type Express } from 'express';
import { discoveryRouter } from './signing/discovery.route.js';
import { jwksRouter } from './signing/jwks.route.js';
import { errorHandler, notFound } from './middleware/error-handler.js';
import { requestLog } from './middleware/request-log.js';
import { authRouter } from './modules/auth/auth.route.js';
import { healthRouter } from './modules/health/health.route.js';

export function createApp(): Express {
  const app = express();
  app.disable('x-powered-by'); // don't advertise the framework in every response

  // 1. before anything else, so even rejected requests are logged
  app.use(requestLog);
  // 2. parse JSON bodies (bad JSON -> 400 invalid_json via the error handler)
  app.use(express.json({ limit: '100kb' }));

  // 3. routes
  app.use(healthRouter);
  app.use(jwksRouter);
  app.use(discoveryRouter);
  app.use(authRouter);

  // 4. nothing matched -> 404; then ALL errors -> problem+json. Must be last.
  app.use(notFound);
  app.use(errorHandler);

  return app;
}
