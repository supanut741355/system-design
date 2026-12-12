// The USER token: a JWT that proves "this browser is logged in as user X"
// on the management API (DESIGN.md §6.4). It lives only in the HttpOnly cookie.
//
//   header  { alg: RS256, kid, typ: at+jwt }
//   payload { iss, aud: "management-api", sub: <user id>, jti, iat, exp, csrf_hash }
//
// - aud "management-api": order-service only accepts aud "order-service", so a
//   user token can never be used as an integration token (or the reverse).
// - No roles inside: auth-server reads memberships and permissions from the DB
//   on each request, so a role change applies immediately.
// - csrf_hash = SHA-256 of the csrf_token cookie value. Step 8 checks
//   sha256(X-CSRF-Token header) === csrf_hash. The hash sits inside a signed,
//   HttpOnly token, so an attacker can't forge a matching pair.
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { SignJWT } from 'jose';
import { config } from '../../config.js';
import { getSigningKey } from '../../signing/signing-keys.js';

export const USER_TOKEN_AUDIENCE = 'management-api';
export const USER_TOKEN_TTL_SECONDS = 15 * 60;

export interface IssuedUserToken {
  token: string;     // goes into the HttpOnly access_token cookie, never into a response body
  csrfToken: string; // goes into the readable csrf_token cookie (and the login response body)
  expiresAt: Date;
}

export async function issueUserToken(userId: string): Promise<IssuedUserToken> {
  const { kid, privateKey } = getSigningKey();
  const csrfToken = randomBytes(32).toString('base64url');
  const now = Math.floor(Date.now() / 1000);
  const exp = now + USER_TOKEN_TTL_SECONDS;

  const token = await new SignJWT({ csrf_hash: sha256Base64url(csrfToken) })
    .setProtectedHeader({ alg: 'RS256', kid, typ: 'at+jwt' })
    .setIssuer(config.issuer)
    .setAudience(USER_TOKEN_AUDIENCE)
    .setSubject(userId)
    .setJti(randomUUID())
    .setIssuedAt(now)
    .setExpirationTime(exp)
    .sign(privateKey);

  return { token, csrfToken, expiresAt: new Date(exp * 1000) };
}

export function sha256Base64url(value: string): string {
  return createHash('sha256').update(value).digest('base64url');
}
