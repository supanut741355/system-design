// GET /.well-known/jwks.json: the PUBLIC keys that verify our tokens (RFC 7517 JWK Set).
// order-service fetches this once, caches it, and verifies every token locally.
import { Router } from 'express';
import { getPublicJwks } from './signing-keys.js';

export const jwksRouter = Router();

jwksRouter.get('/.well-known/jwks.json', async (_req, res) => {
  // Verifiers may cache it for 5 minutes. jose's verifier also refetches early
  // when it sees a kid it doesn't know yet, so a new key is picked up quickly.
  res.set('Cache-Control', 'public, max-age=300');
  res.json(await getPublicJwks());
});
