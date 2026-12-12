// CSRF check (DESIGN.md §6.4, CSRF layer 3). Runs AFTER authenticateUser.
//
// A state-changing request must carry the X-CSRF-Token header, and
//   sha256(header) must equal csrf_hash inside the user's signed JWT.
//
// Why this stops CSRF: another site can make the browser SEND our cookies,
// but it can't READ them (or our responses), so it can't know the value to put
// in the header. And because the expected hash lives inside the signed HttpOnly
// JWT, planting a fake csrf_token cookie doesn't help either.
import { timingSafeEqual } from 'node:crypto';
import type { Request, RequestHandler } from 'express';
import { HttpProblem } from '../lib/problem.js';
import { sha256Base64url } from '../modules/auth/user-token.js';
import { currentUser } from './authenticate-user.js';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

export const csrfProtection: RequestHandler = (req, _res, next) => {
  if (!SAFE_METHODS.has(req.method)) assertCsrfToken(req);
  next();
};

export function assertCsrfToken(req: Request): void {
  const header = req.get('x-csrf-token');
  if (!header) {
    throw new HttpProblem(403, 'csrf_token_invalid', 'Missing X-CSRF-Token header');
  }
  const actual = Buffer.from(sha256Base64url(header));
  const expected = Buffer.from(currentUser(req).csrfHash);
  // Both are 43-char base64url SHA-256 digests; compare in constant time.
  if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
    throw new HttpProblem(403, 'csrf_token_invalid', 'X-CSRF-Token does not match this session');
  }
}
