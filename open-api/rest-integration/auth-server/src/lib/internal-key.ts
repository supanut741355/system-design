// X-Internal-Key: how auth-server knows a call to /internal/* comes from one
// of our own services (order-service), not from a partner or the internet.
//
// A shared secret is enough for the POC. Production would use mTLS or a
// network policy so /internal isn't even reachable from outside (DESIGN.md §7.3).
import { createHash, timingSafeEqual } from 'node:crypto';
import type { RequestHandler } from 'express';
import { HttpProblem } from './problem.js';

const digest = (value: string) => createHash('sha256').update(value, 'utf8').digest();

/**
 * Constant-time compare. Hashing first gives both sides the same length
 * (timingSafeEqual needs that), so the time taken reveals neither the key's
 * length nor how many leading characters were right.
 */
export function internalKeyMatches(presented: string | undefined, expected: string): boolean {
  return timingSafeEqual(digest(presented ?? ''), digest(expected)) && presented !== undefined;
}

/** Missing or wrong key -> 401, one answer for both. The key is never logged. */
export function requireInternalKey(expected: string): RequestHandler {
  return (req, _res, next) => {
    if (!internalKeyMatches(req.get('x-internal-key'), expected)) {
      throw new HttpProblem(401, 'internal_key_invalid', 'This endpoint is for internal services only');
    }
    next();
  };
}
