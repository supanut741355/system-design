// POST /oauth/token: the client_credentials grant (DESIGN.md §6.2, RFC 6749 §4.4).
//
//   POST /oauth/token
//   Authorization: Basic base64(client_id:client_secret)
//   Content-Type: application/x-www-form-urlencoded
//
//   grant_type=client_credentials[&scope=orders:read]
//
//   200 { "access_token": "eyJ…", "token_type": "Bearer", "expires_in": 300 }
//
// Not browser-facing: no cookies, no CSRF, no CORS. Errors use the RFC 6749
// shape { error, error_description } (see the error middleware at the bottom).
//
// Order:
//   1. rate limit per IP (every request)           429 rate_limited
//   2. form body, single-valued params              400 invalid_request
//   3. credentials present, one method only         401 invalid_client / 400 invalid_request
//   4. grant_type = client_credentials              400 invalid_request / unsupported_grant_type
//   5. authenticate (lookup + 2 compares)           401 invalid_client (ONE answer for every failure)
//   6. rate limit per client_id (successes only)    429 rate_limited
//   7. teams claim from the grants (+ down-scope)   400 invalid_scope
//   8. last_used_at, sign, 200
import express, { type ErrorRequestHandler, Router } from 'express';
import { config } from '../../config.js';
import { createRateLimiter } from '../../lib/rate-limit.js';
import { authenticateClient, readClientCredentials } from './client-auth.js';
import { buildTeamsClaim, issueIntegrationToken } from './integration-token.js';
import { loadGrants, touchSecret } from './oauth.repo.js';
import { invalidClient, OAuthError } from './oauth-error.js';

export const oauthRouter = Router();

// Per IP: caps guessing and hammering from one place.
// Per client_id: counts SUCCESSFUL authentications only, so a stranger who
// knows a client_id (they are not secret) can't lock the real client out by
// spamming wrong secrets; their failures count against their own IP.
const perIp = createRateLimiter({ limit: config.tokenRateLimitPerMinute, windowMs: 60_000 });
const perClient = createRateLimiter({ limit: config.tokenRateLimitPerMinute, windowMs: 60_000 });

function rateLimited(retryAfterSeconds: number): OAuthError {
  return new OAuthError(429, 'rate_limited', 'Too many token requests, slow down', {
    'Retry-After': String(retryAfterSeconds),
  });
}

oauthRouter.post(
  '/oauth/token',
  (req, res, next) => {
    // RFC 6749 §5.1: token responses must not be cached (errors included, to be safe)
    res.set({ 'Cache-Control': 'no-store', Pragma: 'no-cache' });
    // 1.
    const ip = perIp.hit(`ip:${req.ip}`);
    if (!ip.allowed) throw rateLimited(ip.retryAfterSeconds);
    next();
  },
  express.urlencoded({ extended: false, limit: '10kb' }),
  async (req, res) => {
    // 2.
    if (!req.is('application/x-www-form-urlencoded')) {
      throw new OAuthError(400, 'invalid_request', 'Send the body as application/x-www-form-urlencoded');
    }
    const body = req.body as Record<string, unknown>;
    for (const [key, value] of Object.entries(body)) {
      if (typeof value !== 'string') {
        throw new OAuthError(400, 'invalid_request', `Parameter ${key} must appear only once`);
      }
    }

    // 3.
    const credentials = readClientCredentials(req);

    // 4.
    if (body.grant_type === undefined) throw new OAuthError(400, 'invalid_request', 'grant_type is required');
    if (body.grant_type !== 'client_credentials') {
      throw new OAuthError(400, 'unsupported_grant_type', 'Only grant_type=client_credentials is supported');
    }

    // 5.
    const client = await authenticateClient(credentials);
    if (!client) throw invalidClient();

    // 6.
    const quota = perClient.hit(`client:${client.clientId}`);
    if (!quota.allowed) throw rateLimited(quota.retryAfterSeconds);

    // 7. read the grants NOW (not cached), the only source of what it may do
    const teams = buildTeamsClaim(await loadGrants(client.integrationId), body.scope as string | undefined);

    // 8.
    await touchSecret(client.secretId);
    const { token, expiresIn } = await issueIntegrationToken({
      integrationId: client.integrationId,
      clientId: client.clientId,
      teams,
      tokensValidAfter: client.tokensValidAfter,
    });
    // No refresh_token (RFC 6749 §4.4.3): the client just asks again.
    res.json({ access_token: token, token_type: 'Bearer', expires_in: expiresIn });
  },
);

// Errors from this router -> RFC 6749 §5.2 JSON. Anything unexpected goes on
// to the app's error handler (500 problem, real error logged, nothing leaked).
const oauthErrors: ErrorRequestHandler = (err, _req, res, next) => {
  if (err instanceof OAuthError) {
    res.status(err.status).set(err.headers).json(err);
    return;
  }
  const type = (err as { type?: unknown } | null)?.type;
  if (type === 'entity.parse.failed' || type === 'entity.too.large') {
    res.status(400).json(new OAuthError(400, 'invalid_request', 'The request body could not be read'));
    return;
  }
  next(err);
};
oauthRouter.use(oauthErrors);
