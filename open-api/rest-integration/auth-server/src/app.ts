// Builds the Express app: middlewares and routes, in order.
// Kept separate from index.ts (which only starts the server) so later steps
// can add routes here without touching startup / shutdown.
import cookieParser from 'cookie-parser';
import cors from 'cors';
import express, { type Express, type RequestHandler } from 'express';
import { config } from './config.js';
import { authenticateUser } from './middleware/authenticate-user.js';
import { csrfProtection } from './middleware/csrf.js';
import { errorHandler, notFound } from './middleware/error-handler.js';
import { originCheck } from './middleware/origin-check.js';
import { requestLog } from './middleware/request-log.js';
import { authRouter } from './modules/auth/auth.route.js';
import { healthRouter } from './modules/health/health.route.js';
import { integrationsRouter } from './modules/integrations/integrations.route.js';
import { internalRouter } from './modules/internal/revocations.route.js';
import { meRouter } from './modules/me/me.route.js';
import { oauthRouter } from './modules/oauth/token.route.js';
import { teamsRouter } from './modules/teams/teams.route.js';
import { discoveryRouter } from './signing/discovery.route.js';
import { jwksRouter } from './signing/jwks.route.js';

// CORS for the browser UI (DESIGN.md §6.4). `origin` is an exact allowlist:
// an allowed Origin gets Access-Control-Allow-Origin: <that origin>, any other
// gets NO such header, so the browser hides the response from that page.
// Never reflect any Origin: with credentials that would let every site read
// our responses (including, from step 10 on, a new client_secret).
const browserCors = cors({
  origin: config.allowedOrigins,
  credentials: true, // let the UI's fetch(..., { credentials: 'include' }) send cookies
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
  allowedHeaders: ['Content-Type', 'X-CSRF-Token'],
  maxAge: 600, // the browser may cache a preflight answer for 10 minutes
});

// Responses on /v1 are per-user (and some will hold secrets): never cache them.
const noStore: RequestHandler = (_req, res, next) => {
  res.set('Cache-Control', 'no-store');
  next();
};

export function createApp(): Express {
  const app = express();
  app.disable('x-powered-by'); // don't advertise the framework in every response

  // 1. before anything else, so even rejected requests are logged
  app.use(requestLog);
  // 1b. POST /oauth/token: machine-to-machine, form bodies, RFC 6749 errors.
  //     Mounted BEFORE the JSON parser, so even a broken JSON body there gets
  //     an OAuth-shaped error instead of a problem+json one.
  app.use(oauthRouter);
  // 2. parse JSON bodies (bad JSON -> 400 invalid_json via the error handler) and cookies
  app.use(express.json({ limit: '100kb' }));
  app.use(cookieParser());

  // 3. public, cookie-free routes
  app.use(healthRouter);
  app.use(jwksRouter);
  app.use(discoveryRouter);
  // 3b. service-to-service: X-Internal-Key, no cookies, no CORS (browsers never call it)
  app.use(internalRouter);

  // 4. browser-facing routes: CORS first (it also answers preflight OPTIONS),
  //    then refuse state-changing requests from origins not on the allowlist
  app.use(['/auth', '/v1'], browserCors, originCheck);
  app.use(authRouter);

  // 5. the management API: logged in (cookie only) + CSRF token on POST/PUT/PATCH/DELETE.
  //    Authentication runs before routing, so a logged-out caller gets 401 for
  //    every /v1 path and learns nothing about which routes exist.
  app.use('/v1', authenticateUser(), csrfProtection, noStore, meRouter, teamsRouter, integrationsRouter);

  // 6. nothing matched -> 404; then ALL errors -> problem+json. Must be last.
  app.use(notFound);
  app.use(errorHandler);

  return app;
}
