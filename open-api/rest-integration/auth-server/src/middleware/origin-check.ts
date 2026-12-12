// Origin check (DESIGN.md §6.4, CSRF layer 2).
//
// Browsers send an Origin header on cross-site requests (and on same-origin
// POSTs). If a state-changing request arrives with an Origin that is not one
// of OUR UI origins, some other website's page made the browser send it:
// refuse it, even before looking at cookies.
//
// No Origin header at all (curl, server-to-server): allowed here. Those
// requests can't carry the victim's cookies, and CSRF layer 3 still applies.
import type { RequestHandler } from 'express';
import { config } from '../config.js';
import { HttpProblem } from '../lib/problem.js';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

export const originCheck: RequestHandler = (req, _res, next) => {
  const origin = req.get('origin');
  if (SAFE_METHODS.has(req.method) || origin === undefined) return next();

  if (!config.allowedOrigins.includes(origin)) {
    throw new HttpProblem(403, 'origin_not_allowed', `Requests from origin ${origin} are not allowed`);
  }
  next();
};
