// Validates a request body with a zod schema.
// Valid   -> returns typed data.
// Invalid -> throws a 400 problem listing every problem field, e.g.
//   { "code": "invalid_request", "errors": [{ "path": "email", "message": "Invalid email address" }] }
import type { z } from 'zod';
import { HttpProblem } from './problem.js';

export function parseBody<T extends z.ZodType>(schema: T, body: unknown): z.infer<T> {
  const result = schema.safeParse(body);
  if (!result.success) {
    throw new HttpProblem(400, 'invalid_request', 'The request body is invalid', {
      errors: result.error.issues.map((issue) => ({
        path: issue.path.join('.'),
        message: issue.message, // zod messages never contain the submitted value
      })),
    });
  }
  return result.data;
}

// The canonical 8-4-4-4-12 hex form. Checked BEFORE a value reaches a
// `uuid` column: Postgres would reject "abc" with an error (-> 500).
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isUuid(value: unknown): value is string {
  return typeof value === 'string' && UUID.test(value);
}
