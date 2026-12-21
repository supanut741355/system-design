// Request body for POST /v1/integrations (DESIGN.md §7.5, validation steps 1-3).
// Only the SHAPE is checked here; whether each permission exists and is an
// 'api' one needs the DB (route), and who may grant what is policy.ts.
import { z } from 'zod';
import { isUuid } from '../../lib/validate.js';

const TeamId = z
  .string()
  .refine(isUuid, { message: 'must be a UUID' })
  .transform((id) => id.toLowerCase()); // so "A1FA…" and "a1fa…" count as the same team

const Grant = z.object({
  team_id: TeamId,
  permissions: z
    .array(z.string().max(64))
    .min(1, { message: 'grant at least one permission' })
    .max(20)
    .refine((ps) => new Set(ps).size === ps.length, { message: 'duplicate permission' }),
});

export const CreateIntegrationBody = z.object({
  // 1. 1-100 chars after trimming (same rule as the DB CHECK on integrations.name)
  name: z.string().trim().min(1).max(100),
  // 2. 1-10 grants, each team once
  grants: z
    .array(Grant)
    .min(1, { message: 'grant access to at least one team' })
    .max(10)
    .refine((gs) => new Set(gs.map((g) => g.team_id)).size === gs.length, {
      message: 'each team_id may appear only once',
    }),
});

export type CreateIntegrationInput = z.infer<typeof CreateIntegrationBody>;
export type GrantInput = CreateIntegrationInput['grants'][number];

// POST /v1/integrations/:id/rotate-secret (DESIGN.md §7.1, D5)
//   grace_period_seconds: how long the OLD secret keeps working. Default 1 h, max 24 h.
//   0 = compromise mode: the old secret dies now, and so do tokens already issued.
export const RotateSecretBody = z.object({
  grace_period_seconds: z.number().int().min(0).max(86_400).default(3_600),
});

// POST /v1/integrations/:id/revoke (DESIGN.md §7.1). The reason is optional,
// shown in the detail and kept in the audit log. Blank counts as no reason.
export const RevokeBody = z.object({
  reason: z
    .string()
    .trim()
    .max(500)
    .optional()
    .transform((r) => (r ? r : null)),
});
