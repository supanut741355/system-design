// GET /.well-known/oauth-authorization-server: OAuth server metadata (RFC 8414).
// A client library reads this one URL and learns everything else: where to get
// tokens, where the public keys are, which grant types and auth methods work.
import { Router } from 'express';
import { config } from '../config.js';
import { pool } from '../db.js';

export const discoveryRouter = Router();

discoveryRouter.get('/.well-known/oauth-authorization-server', async (_req, res) => {
  // Scopes an integration can be granted = permissions of kind 'api'.
  const { rows } = await pool.query<{ key: string }>(
    `SELECT key FROM permissions WHERE kind = 'api' ORDER BY key`,
  );
  const url = (path: string) => new URL(path, config.issuer).href;

  res.set('Cache-Control', 'public, max-age=3600');
  res.json({
    issuer: config.issuer,
    token_endpoint: url('/oauth/token'), // built in step 14
    jwks_uri: url('/.well-known/jwks.json'),
    grant_types_supported: ['client_credentials'],
    token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
    // Required by RFC 8414. Empty: there is no /authorize endpoint, so no response types.
    response_types_supported: [],
    scopes_supported: rows.map((r) => r.key),
  });
});
