// The INTEGRATION access token (DESIGN.md §6.3), used as a Bearer token on order-service.
//
//   header  { alg: RS256, kid, typ: at+jwt }
//   payload { iss, aud: "order-service", sub: <integration id>, client_id, iat, exp (+5 min), jti,
//             teams: { "<team uuid>": ["orders:read", ...], ... } }
//
// - A `teams` MAP and deliberately NO flat `scope`: with a flat scope, a resource
//   server could check "orders:read" without asking "in WHICH team?", which is
//   a cross-tenant bug waiting to happen. order-service must look up the team
//   from the URL in this map.
// - aud "order-service": the management API only accepts "management-api", so
//   this token can't be used as a user session (and the reverse).
// - 5 minutes: short, because revocation must reach order-service quickly (§8.4).
// - No refresh token (RFC 6749 §4.4.3): the client just asks for a new one.
import { randomUUID } from 'node:crypto';
import { SignJWT } from 'jose';
import { config } from '../../config.js';
import { getSigningKey } from '../../signing/signing-keys.js';
import { OAuthError } from './oauth-error.js';

export const INTEGRATION_TOKEN_AUDIENCE = 'order-service';
export const INTEGRATION_TOKEN_TTL_SECONDS = 5 * 60;

export type TeamsClaim = Record<string, string[]>;

/**
 * The `teams` claim: the integration's grants, optionally DOWN-scoped.
 *
 * `scope` (space-separated, optional) asks for LESS than the grants: each
 * team keeps only the requested permissions, and a team left with none is
 * dropped. Asking for something the integration holds in no team is
 * invalid_scope: a token never carries more than the grants.
 */
export function buildTeamsClaim(grants: TeamsClaim, scope?: string): TeamsClaim {
  if (scope === undefined) return grants;

  const requested = new Set(scope.split(' ').filter(Boolean));
  if (requested.size === 0) throw new OAuthError(400, 'invalid_scope', 'scope is empty');

  const held = new Set(Object.values(grants).flat());
  const notHeld = [...requested].filter((p) => !held.has(p)).sort();
  if (notHeld.length > 0) {
    throw new OAuthError(400, 'invalid_scope', `Not granted to this client: ${notHeld.join(' ')}`);
  }

  const teams: TeamsClaim = {};
  for (const [teamId, permissions] of Object.entries(grants)) {
    const kept = permissions.filter((p) => requested.has(p));
    if (kept.length > 0) teams[teamId] = kept;
  }
  return teams;
}

/**
 * iat for a new token, in whole seconds, STRICTLY after tokens_valid_after.
 *
 * order-service rejects tokens with iat <= tokens_valid_after (§8.4). iat has
 * 1-second resolution, tokens_valid_after has microseconds: after a rotation
 * with grace 0 at 10:00:00.300, a token issued at 10:00:00.800 would get
 * iat = 10:00:00, look "older" than the rotation, and be refused for its whole
 * life. So such a token gets iat = 10:00:01 instead (at most 1 s ahead).
 * Tokens from BEFORE the rotation keep their real iat and stay refused.
 */
export function issuedAtFor(nowMs: number, tokensValidAfter: Date | null): number {
  const now = Math.floor(nowMs / 1000);
  if (!tokensValidAfter) return now;
  return Math.max(now, Math.floor(tokensValidAfter.getTime() / 1000) + 1);
}

export async function issueIntegrationToken(input: {
  integrationId: string;
  clientId: string;
  teams: TeamsClaim;
  tokensValidAfter: Date | null;
}) {
  const { kid, privateKey } = getSigningKey();
  const now = issuedAtFor(Date.now(), input.tokensValidAfter);

  const token = await new SignJWT({ client_id: input.clientId, teams: input.teams })
    .setProtectedHeader({ alg: 'RS256', kid, typ: 'at+jwt' })
    .setIssuer(config.issuer)
    .setAudience(INTEGRATION_TOKEN_AUDIENCE)
    .setSubject(input.integrationId)
    .setJti(randomUUID())
    .setIssuedAt(now)
    .setExpirationTime(now + INTEGRATION_TOKEN_TTL_SECONDS)
    .sign(privateKey);

  return { token, expiresIn: INTEGRATION_TOKEN_TTL_SECONDS };
}
