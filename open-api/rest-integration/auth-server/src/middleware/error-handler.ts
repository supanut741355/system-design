// The last two middlewares in the app.
//   notFound:     no route matched -> 404 problem
//   errorHandler: ANY error thrown in a route -> problem+json response
//
// Express 5 forwards errors from async handlers by itself, so routes can just
// `throw` (or let a rejected promise bubble up). No try/catch + next(err) needed.
import type { ErrorRequestHandler, RequestHandler } from 'express';
import { HttpProblem } from '../lib/problem.js';

export const notFound: RequestHandler = (req, _res, next) => {
  next(new HttpProblem(404, 'not_found', `No route for ${req.method} ${req.path}`));
};

export const errorHandler: ErrorRequestHandler = (err, req, res, next) => {
  if (res.headersSent) return next(err); // too late to send a problem; let Express close it

  const problem = toProblem(err);
  if (problem.status >= 500) {
    // Log the real error for us; the caller only gets a generic message.
    console.error(`[error] ${req.method} ${req.originalUrl}`, err);
  }
  res.status(problem.status).type('application/problem+json').json(problem);
};

function toProblem(err: unknown): HttpProblem {
  if (err instanceof HttpProblem) return err;

  // Errors thrown by express.json() for a bad request body
  if (isBodyParserError(err)) {
    if (err.type === 'entity.parse.failed') {
      return new HttpProblem(400, 'invalid_json', 'The request body is not valid JSON');
    }
    if (err.type === 'entity.too.large') {
      return new HttpProblem(413, 'body_too_large', 'The request body is too large');
    }
    return new HttpProblem(err.status, 'bad_request', err.message);
  }

  // Anything else is a bug or an outage: never leak internals (SQL, stack traces).
  return new HttpProblem(500, 'internal_error', 'Something went wrong');
}

function isBodyParserError(err: unknown): err is { type: string; status: number; message: string } {
  return (
    typeof err === 'object' &&
    err !== null &&
    typeof (err as { type?: unknown }).type === 'string' &&
    typeof (err as { status?: unknown }).status === 'number'
  );
}
