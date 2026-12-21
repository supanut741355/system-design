// The middleware every /v1 route sits behind: Bearer token -> req.integration.
// Wires jwks.ts + verify-token.ts + revocation-cache.ts to the real config.
//
//   1. a Bearer token            (verify-token.ts)
//   2. signed by auth-server, for us, not expired   (verify-token.ts + jwks.ts)
//   3. not revoked since it was issued              (revocation-cache.ts)
import type { Request, RequestHandler } from 'express';
import { config } from '../config.js';
import { createKeyResolver } from './jwks.js';
import { checkNotRevoked, createRevocationCache } from './revocation-cache.js';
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
export const revocations = createRevocationCache({
  url: config.revocationsUrl,
  internalKey: config.internalApiKey,
  pollIntervalMs: config.revocationPollSeconds * 1000,
});

export const authenticateIntegration: RequestHandler = async (req, _res, next) => {
  const token = readBearerToken(req.get('authorization'));
  const integration = await verifyIntegrationToken(token);
  await checkNotRevoked(revocations, integration, { retryAfterSeconds: config.revocationPollSeconds });
  req.integration = integration;
  next();
};

/** For handlers behind authenticateIntegration: the verified caller. */
export function currentIntegration(req: Request): Integration {
  if (!req.integration) throw new Error('currentIntegration() used on a route without authenticateIntegration');
  return req.integration;
}
