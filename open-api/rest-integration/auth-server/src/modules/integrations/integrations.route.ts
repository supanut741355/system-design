// POST /v1/integrations: create an integration (DESIGN.md §4.4, §7.5, §8.1).
// Mounted under /v1 in app.ts: the caller is logged in and passed the CSRF check.
//
// Order (each step stops the request; nothing is written until step 5):
//   1-2. body shape           400 invalid_request
//   3.   permissions          400 unknown_permissions / permission_not_grantable
//   4.   policy (every team)  403 insufficient_team_permission / grant_exceeds_ceiling (+ denied audit)
//   5.   ONE transaction      integration + grants + secret hash + audit row -> 201
//
// Why no lock between the policy check and the insert (unlike step 10)? If the
// caller loses a permission a millisecond after the check, the result equals
// creating it a millisecond earlier, which was allowed. Role edits never
// change existing integrations anyway: grants are a snapshot (D10).
import { Router } from 'express';
import { withTransaction } from '../../db.js';
import { writeAudit, writeDeniedAudit } from '../../lib/audit.js';
import { listMemberships } from '../../lib/permissions.js';
import { HttpProblem } from '../../lib/problem.js';
import { generateClientId, generateClientSecret, hashSecret, secretHint } from '../../lib/secrets.js';
import { parseBody } from '../../lib/validate.js';
import { currentUser } from '../../middleware/authenticate-user.js';
import { findPermissionKinds, insertGrants, insertIntegration, insertSecret } from './integrations.repo.js';
import { checkCreatePolicy } from './policy.js';
import { CreateIntegrationBody } from './schemas.js';

export const integrationsRouter = Router();

integrationsRouter.post('/integrations', async (req, res) => {
  const user = currentUser(req);

  // 1-2. shape
  const body = parseBody(CreateIntegrationBody, req.body);
  const grants = body.grants.map((g) => ({ team_id: g.team_id, permissions: [...g.permissions].sort() }));

  // 3. every key is in the catalog, and is an 'api' permission (what an
  //    integration may do on order-service). Management permissions such as
  //    integrations:create are for people only. (A DB trigger refuses them too.)
  const keys = [...new Set(grants.flatMap((g) => g.permissions))];
  const kinds = await findPermissionKinds(keys);
  const unknown = keys.filter((k) => !kinds.has(k)).sort();
  if (unknown.length > 0) {
    throw new HttpProblem(400, 'unknown_permissions', 'Some permissions are not in the catalog', { unknown });
  }
  const notApi = keys.filter((k) => kinds.get(k) !== 'api').sort();
  if (notApi.length > 0) {
    throw new HttpProblem(400, 'permission_not_grantable', 'Only api permissions can be granted to an integration', {
      permissions: notApi,
    });
  }

  // 4. policy, against the caller's effective permissions right now (read from the DB)
  const denial = checkCreatePolicy(await listMemberships(user.id), grants);
  if (denial) {
    await writeDeniedAudit({
      actorType: 'user',
      actorId: user.id,
      action: 'integration.created',
      teamIds: [denial.teamId],
      metadata: { reason: denial.code, team_id: denial.teamId, permission: denial.permission, name: body.name },
    });
    const detail =
      denial.code === 'insufficient_team_permission'
        ? `You need ${denial.permission} in team ${denial.teamId}`
        : `You cannot grant ${denial.permission} in team ${denial.teamId}: you do not hold it there`;
    throw new HttpProblem(403, denial.code, detail, { team_id: denial.teamId, permission: denial.permission });
  }

  // 5. one transaction: all four writes commit together, or none do
  const clientSecret = generateClientSecret(); // lives only in this request; the DB gets its hash
  const integration = await withTransaction(async (client) => {
    const row = await insertIntegration(client, {
      clientId: generateClientId(), // ~131 random bits: a collision is not a practical concern
      name: body.name,
      createdBy: user.id,
    });
    await insertGrants(client, row.id, grants);
    await insertSecret(client, {
      integrationId: row.id,
      secretHash: hashSecret(clientSecret),
      secretHint: secretHint(clientSecret),
      createdBy: user.id,
    });
    await writeAudit(client, {
      actorType: 'user',
      actorId: user.id,
      action: 'integration.created',
      integrationId: row.id,
      teamIds: grants.map((g) => g.team_id),
      // the hint identifies the secret; the secret itself is NEVER written anywhere
      metadata: { name: row.name, client_id: row.client_id, secret_hint: secretHint(clientSecret), grants },
    });
    return row;
  });

  // /v1 responses are already Cache-Control: no-store (app.ts): this body holds a secret.
  res
    .status(201)
    .location(`/v1/integrations/${integration.id}`)
    .json({
      id: integration.id,
      client_id: integration.client_id,
      client_secret: clientSecret, // shown ONCE: only its hash is stored, so it can't be shown again
      name: integration.name,
      status: integration.status,
      grants,
      created_at: integration.created_at.toISOString(),
    });
});
