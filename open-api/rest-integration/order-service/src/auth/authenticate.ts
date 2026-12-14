// The middleware every /v1 route sits behind: Bearer token -> req.integration.
// Wires jwks.ts + verify-token.ts to the real config.
import type { Request, RequestHandler } from 'express';
import { config } from '../config.js';
import { createKeyResolver } from './jwks.js';
import { createTokenVerifier, type Integration, readBearerToken } from './verify-token.js';

declare global {
  namespace Express {
    interface Request {
      integration?: Integration;
    }
  }
}

export const keyResolver = createKeyResolver({ url: config.jwksUrl, cacheMaxAgeMs: config.jwksCacheMaxAgeMs });
const verifyIntegrationToken = createTokenVerifier({ keys: keyResolver.getKey, issuer: config.issuer });

export const authenticateIntegration: RequestHandler = async (req, _res, next) => {
  const token = readBearerToken(req.get('authorization'));
  req.integration = await verifyIntegrationToken(token);
  next();
};

/** For handlers behind authenticateIntegration: the verified caller. */
export function currentIntegration(req: Request): Integration {
  if (!req.integration) throw new Error('currentIntegration() used on a route without authenticateIntegration');
  return req.integration;
}
