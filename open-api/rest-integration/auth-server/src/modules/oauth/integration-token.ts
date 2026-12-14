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

export async function issueIntegrationToken(input: { integrationId: string; clientId: string; teams: TeamsClaim }) {
  const { kid, privateKey } = getSigningKey();
  const now = Math.floor(Date.now() / 1000);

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
