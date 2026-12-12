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
import { errors, jwtVerify, SignJWT } from 'jose';
import { config } from '../../config.js';
import { HttpProblem } from '../../lib/problem.js';
import { getSigningKey, getVerificationKeys } from '../../signing/signing-keys.js';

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

export interface SessionUser {
  id: string;        // sub
  csrfHash: string;  // compared with sha256(X-CSRF-Token) on state-changing requests
  expiresAt: Date;
}

/**
 * Checks a user token from the cookie. Every check must pass:
 *   signature (one of our published keys, chosen by kid) + alg RS256 only,
 *   typ at+jwt, iss = us, aud = management-api, not expired, required claims present.
 * Throws a 401 problem otherwise.
 */
export async function verifyUserToken(token: string): Promise<SessionUser> {
  const keys = getVerificationKeys(); // outside the try: a server bug must be a 500, not a 401
  try {
    const { payload } = await jwtVerify(token, keys, {
      issuer: config.issuer,
      audience: USER_TOKEN_AUDIENCE,
      algorithms: ['RS256'], // pinned: a token claiming "none" or HS256 is rejected
      typ: 'at+jwt',
      requiredClaims: ['sub', 'jti', 'iat', 'exp', 'csrf_hash'],
    });
    return {
      id: payload.sub as string,
      csrfHash: payload.csrf_hash as string,
      expiresAt: new Date((payload.exp as number) * 1000),
    };
  } catch (err) {
    if (err instanceof errors.JWTExpired) {
      throw new HttpProblem(401, 'session_expired', 'Your session has expired, please log in again');
    }
    // Bad signature, wrong audience/issuer/typ, malformed... same answer for all:
    // don't tell an attacker which check failed.
    throw new HttpProblem(401, 'session_invalid', 'The session cookie is not valid, please log in again');
  }
}

export function sha256Base64url(value: string): string {
  return createHash('sha256').update(value).digest('base64url');
}
