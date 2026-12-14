// The last two middlewares (same as auth-server):
//   notFound:     no route matched -> 404 problem
//   errorHandler: ANY thrown error -> problem+json (with the problem's headers)
import type { ErrorRequestHandler, RequestHandler } from 'express';
import { HttpProblem } from '../lib/problem.js';

export const notFound: RequestHandler = (req, _res, next) => {
  next(new HttpProblem(404, 'not_found', `No route for ${req.method} ${req.path}`));
};

export const errorHandler: ErrorRequestHandler = (err, req, res, next) => {
  if (res.headersSent) return next(err);

  const problem = toProblem(err);
  if (problem.status >= 500 && !(err instanceof HttpProblem)) {
    console.error(`[error] ${req.method} ${req.originalUrl}`, err); // real error for us only
  }
  res.status(problem.status).set(problem.headers).type('application/problem+json').json(problem);
};

function toProblem(err: unknown): HttpProblem {
  if (err instanceof HttpProblem) return err;

  // Errors thrown by express.json() (orders endpoints, step 16)
  if (isBodyParserError(err)) {
    if (err.type === 'entity.parse.failed') {
      return new HttpProblem(400, 'invalid_json', 'The request body is not valid JSON');
    }
    if (err.type === 'entity.too.large') {
      return new HttpProblem(413, 'body_too_large', 'The request body is too large');
    }
    return new HttpProblem(err.status, 'bad_request', err.message);
  }

  return new HttpProblem(500, 'internal_error', 'Something went wrong'); // never leak internals
}

function isBodyParserError(err: unknown): err is { type: string; status: number; message: string } {
  return (
    typeof err === 'object' &&
    err !== null &&
    typeof (err as { type?: unknown }).type === 'string' &&
    typeof (err as { status?: unknown }).status === 'number'
  );
}
