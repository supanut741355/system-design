// Verifying an integration's Bearer token (DESIGN.md §9, steps 1-2).
//
//   Authorization: Bearer eyJ...
//
// Everything order-service knows about the caller comes from this token: it
// never asks auth-server (or auth_db) "who is this?" per request. That only
// works because the checks are strict:
//
//   signature  RS256 only, with a key from auth-server's JWKS (alg pinned:
//              "none" or HS256-with-the-public-key tricks are refused)
//   iss        exactly the configured auth-server
//   aud        "order-service": a user token (aud=management-api) is refused
//   typ        "at+jwt" (RFC 9068): an ID token or other JWT is refused
//   exp        not expired
//   claims     sub, client_id, jti, iat, exp present; teams is { uuid: [permission...] }
//
// No config import here, so the unit tests can build a verifier with their own keys.
import { errors, jwtVerify, type JWTVerifyGetKey } from 'jose';
import { z } from 'zod';
import { HttpProblem } from '../lib/problem.js';
import { JwksUnavailableError } from './jwks.js';

export const AUDIENCE = 'order-service';
const REALM = 'order-service';

/** The verified caller, put on req.integration. */
export interface Integration {
  id: string; // sub: the integration id (revocation, step 19, is keyed by it)
  clientId: string;
  teams: Record<string, string[]>; // teamId -> permissions (team guard, step 16)
  tokenId: string; // jti
  issuedAt: number; // iat, seconds (revocation compares it with tokens_valid_after)
  expiresAt: Date;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const Claims = z.object({
  sub: z.string().regex(UUID),
  client_id: z.string().min(1),
  jti: z.string().min(1),
  iat: z.number().int(),
  exp: z.number().int(),
  teams: z.record(z.string().regex(UUID), z.array(z.string().min(1)).min(1)),
});

// RFC 6750 §3: every 401 tells the client which scheme to use, and why it failed.
export function bearerChallenge(error?: { code: string; description?: string; scope?: string }): string {
  const parts = [`realm="${REALM}"`];
  if (error) {
    parts.push(`error="${error.code}"`);
    if (error.description) parts.push(`error_description="${error.description}"`);
    if (error.scope) parts.push(`scope="${error.scope}"`);
  }
  return `Bearer ${parts.join(', ')}`;
}

const tokenInvalid = () =>
  new HttpProblem(401, 'token_invalid', 'The access token is not valid', {}, {
    'WWW-Authenticate': bearerChallenge({ code: 'invalid_token' }),
  });

/**
 * "Bearer <token68>" -> the token. No header, or another scheme (Basic,
 * cookies...) -> 401 without an error code: the caller simply didn't
 * authenticate (RFC 6750 §3.1). order-service never reads cookies.
 */
export function readBearerToken(header: string | undefined): string {
  const match = /^Bearer[ ]+(.+)$/i.exec(header?.trim() ?? '');
  if (!match) {
    throw new HttpProblem(401, 'unauthenticated', 'Send Authorization: Bearer <access token>', {}, {
      'WWW-Authenticate': bearerChallenge(),
    });
  }
  const token = match[1]!;
  if (!/^[A-Za-z0-9\-._~+/]+=*$/.test(token)) throw tokenInvalid(); // not even token68
  return token;
}

export interface VerifierOptions {
  keys: JWTVerifyGetKey;
  issuer: string;
  clockToleranceSeconds?: number;
  log?: (message: string) => void; // why a token was refused (never the token itself)
}

export function createTokenVerifier(opts: VerifierOptions): (token: string) => Promise<Integration> {
  const log = opts.log ?? ((m) => console.warn(m));

  return async function verifyIntegrationToken(token) {
    let payload: unknown;
    try {
      ({ payload } = await jwtVerify(token, opts.keys, {
        issuer: opts.issuer,
        audience: AUDIENCE,
        algorithms: ['RS256'],
        typ: 'at+jwt',
        requiredClaims: ['sub', 'client_id', 'jti', 'iat', 'exp', 'teams'],
        clockTolerance: opts.clockToleranceSeconds ?? 5, // small clock skew between hosts
      }));
    } catch (err) {
      if (err instanceof JwksUnavailableError) {
        log(`[auth] cannot verify: ${err.message}`);
        throw new HttpProblem(503, 'jwks_unavailable', 'Tokens cannot be verified right now, retry shortly', {}, {
          'Retry-After': '5',
        });
      }
      if (!(err instanceof errors.JOSEError)) throw err; // a bug, not a bad token: let it be a 500
      if (err instanceof errors.JWTExpired) {
        throw new HttpProblem(401, 'token_expired', 'The access token expired, request a new one', {}, {
          'WWW-Authenticate': bearerChallenge({ code: 'invalid_token', description: 'The access token expired' }),
        });
      }
      // Bad signature, wrong iss/aud/typ, unknown kid, malformed...: one answer to
      // the caller (don't help an attacker), the precise reason in our log.
      const claim = err instanceof errors.JWTClaimValidationFailed ? ` (${err.claim}: ${err.reason})` : '';
      log(`[auth] token rejected: ${err.code}${claim}`);
      throw tokenInvalid();
    }

    const claims = Claims.safeParse(payload);
    if (!claims.success) {
      log(`[auth] token rejected: bad claims (${claims.error.issues.map((i) => i.path.join('.')).join(', ')})`);
      throw tokenInvalid();
    }
    const c = claims.data;
    return {
      id: c.sub,
      clientId: c.client_id,
      teams: c.teams,
      tokenId: c.jti,
      issuedAt: c.iat,
      expiresAt: new Date(c.exp * 1000),
    };
  };
}
