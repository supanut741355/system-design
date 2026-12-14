// Request shapes for the orders API.
import { z } from 'zod';

// Money travels as a STRING with at most 2 decimals ("1250.00"), never a float:
// 0.1 + 0.2 !== 0.3 in JavaScript. A JSON number is accepted on input and
// checked the same way; responses always send strings (Postgres numeric).
const AMOUNT_RULE = 'must be a non-negative amount with at most 2 decimals, below 10000000000, e.g. "12.50"';
const Amount = z
  .union([z.string(), z.number()], { error: (issue) => (issue.input === undefined ? 'is required' : AMOUNT_RULE) })
  .transform((v) => String(v).trim())
  .refine((v) => /^\d{1,10}(\.\d{1,2})?$/.test(v), { message: AMOUNT_RULE });

// strictObject: unknown fields are a 400, not silently ignored. In particular
// a body `team_id` (the team comes ONLY from the verified URL) or `status`
// (new orders are always pending) is refused loudly.
export const CreateOrderBody = z.strictObject({
  customer_name: z.string().trim().min(1).max(200),
  total_amount: Amount,
});
export type CreateOrderInput = z.infer<typeof CreateOrderBody>;

export const ORDER_STATUSES = ['pending', 'paid', 'cancelled'] as const;

export const ListOrdersQuery = z.object({
  status: z.enum(ORDER_STATUSES).optional(),
  limit: z.coerce.number().int().min(1).max(100).default(50),
});
