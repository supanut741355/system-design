// One log line per request, written when the response has been sent:
//   GET /health -> 200 (3ms)
import type { RequestHandler } from 'express';

export const requestLog: RequestHandler = (req, res, next) => {
  const started = performance.now();
  res.on('finish', () => {
    const ms = Math.round(performance.now() - started);
    console.log(`${req.method} ${req.originalUrl} -> ${res.statusCode} (${ms}ms)`);
  });
  next();
};
