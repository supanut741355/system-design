// Builds the Express app: middlewares and routes, in order.
//
// order-service is NOT browser-facing: no CORS, no cookies (cookie-parser isn't
// even installed), no CSRF. The only way in is Authorization: Bearer.
import express, { type Express, type RequestHandler } from 'express';
import { authenticateIntegration } from './auth/authenticate.js';
import { errorHandler, notFound } from './middleware/error-handler.js';
import { requestLog } from './middleware/request-log.js';
import { healthRouter } from './routes/health.route.js';
import { ordersRouter } from './orders/routes.js';
import { meRouter } from './routes/me.route.js';

// Responses are per-integration: never cache them.
const noStore: RequestHandler = (_req, res, next) => {
  res.set('Cache-Control', 'no-store');
  next();
};

export function createApp(): Express {
  const app = express();
  app.disable('x-powered-by');

  // 1. log every request, even rejected ones
  app.use(requestLog);

  // 2. public
  app.use(healthRouter);

  // 3. the data API. Authentication runs BEFORE routing, so a caller without a
  //    valid token gets 401 on every /v1 path and learns nothing about routes.
  //    Each orders route then adds teamGuard + requirePermission (orders/routes.ts).
  app.use('/v1', authenticateIntegration, noStore, meRouter, ordersRouter);

  // 4. nothing matched -> 404; then all errors -> problem+json. Must be last.
  app.use(notFound);
  app.use(errorHandler);

  return app;
}
