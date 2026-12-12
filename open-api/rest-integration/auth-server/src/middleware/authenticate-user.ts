// Reads the user JWT from the HttpOnly cookie and puts the user on req.user.
//
// ONLY the cookie: an `Authorization: Bearer` header is ignored on the
// management API (DESIGN.md §6.4). One way in means the CSRF check can't be
// side-stepped by sending the token another way.
import type { Request, RequestHandler } from 'express';
import { ACCESS_COOKIE } from '../lib/cookies.js';
import { HttpProblem } from '../lib/problem.js';
import { type SessionUser, verifyUserToken } from '../modules/auth/user-token.js';

// Tell TypeScript that Express requests may carry `user`.
declare global {
  namespace Express {
    interface Request {
      user?: SessionUser;
    }
  }
}

/**
 * required (default): no valid session -> 401.
 * optional:           no valid session -> continue with req.user undefined.
 */
export function authenticateUser({ optional = false } = {}): RequestHandler {
  return async (req, _res, next) => {
    const token: unknown = req.cookies?.[ACCESS_COOKIE];
    if (typeof token !== 'string' || token === '') {
      if (optional) return next();
      throw new HttpProblem(401, 'unauthenticated', 'Log in first');
    }
    try {
      req.user = await verifyUserToken(token);
    } catch (err) {
      if (!optional) throw err;
    }
    next();
  };
}

/** For route handlers behind authenticateUser(): the logged-in user. */
export function currentUser(req: Request): SessionUser {
  if (!req.user) throw new Error('currentUser() used on a route without authenticateUser()');
  return req.user;
}
