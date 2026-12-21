// Integration endpoints (DESIGN.md §4.4, §7.1, §7.5, §8.1). Mounted under /v1 in
// app.ts: the caller is logged in (and POSTs passed the CSRF check).
//
//   POST /v1/integrations                    create (below)
//   GET  /v1/teams/:teamId/integrations      list: integrations:read in THAT team
//   GET  /v1/integrations/:id                detail: integrations:read in ANY granted team
//   POST /v1/integrations/:id/rotate-secret  rotate: integrations:rotate in EVERY granted team
//   POST /v1/integrations/:id/revoke         revoke: integrations:revoke in ANY granted team
//
// POST order (each step stops the request; nothing is written until step 5):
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
import { isUuid, parseBody } from '../../lib/validate.js';
import { currentUser } from '../../middleware/authenticate-user.js';
import { requireTeamPermission } from '../../middleware/require-permission.js';
import { currentMembership, requireTeamMember } from '../../middleware/require-team-member.js';
import {
  findIntegration,
  findPermissionKinds,
  insertGrants,
  insertIntegration,
  insertSecret,
  type IntegrationSummaryRow,
  listSecrets,
  listTeamIntegrations,
  lockIntegration,
  markRevoked,
  revokeValidSecrets,
  rotateOutSecrets,
  setTokensValidAfter,
} from './integrations.repo.js';
import { checkCreatePolicy, checkReadAccess, checkRevokePolicy, checkRotatePolicy } from './policy.js';
import { CreateIntegrationBody, RevokeBody, RotateSecretBody } from './schemas.js';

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

// ---------------------------------------------------------------------------
// Reads (step 13). Grants list ALL teams an integration reaches, not only the
// caller's: when Beta shares ERP Sync with Alpha, Beta should see that the same
// credential also opens Alpha (its blast radius), to decide on rotate/revoke.
// ---------------------------------------------------------------------------

function toSummary(row: IntegrationSummaryRow) {
  return {
    id: row.id,
    client_id: row.client_id,
    name: row.name,
    status: row.status,
    created_at: row.created_at.toISOString(),
    created_by: row.created_by, // history only: integrations belong to teams, not people (§4.4)
    revoked: row.revoked && { ...row.revoked, at: new Date(row.revoked.at).toISOString() },
    grants: row.grants,
  };
}

integrationsRouter.get(
  '/teams/:teamId/integrations',
  requireTeamMember, // not a member -> 404
  requireTeamPermission('integrations:read'), // member without it -> 403
  async (req, res) => {
    const rows = await listTeamIntegrations(currentMembership(req).teamId);
    res.json({ integrations: rows.map(toSummary) });
  },
);

integrationsRouter.get('/integrations/:id', async (req, res) => {
  const user = currentUser(req);
  const notFound = new HttpProblem(404, 'integration_not_found', 'Integration not found');

  const id = req.params.id;
  const row = isUuid(id) ? await findIntegration(id.toLowerCase()) : undefined;
  if (!row) throw notFound;

  // An integration's teams are only known after loading it, so this check
  // can't be a route middleware like requireTeamMember.
  const access = checkReadAccess(await listMemberships(user.id), row.grants.map((g) => g.team_id));
  if (access === 'not_found') throw notFound; // the same 404 as "no such id"
  if (access === 'forbidden') {
    throw new HttpProblem(403, 'insufficient_team_permission', 'You need integrations:read in one of its teams', {
      permission: 'integrations:read',
    });
  }

  res.json({
    ...toSummary(row),
    // hint + status + dates only; the stored hash never leaves the DB
    secrets: (await listSecrets(row.id)).map((s) => ({
      hint: s.hint,
      status: s.status,
      created_at: s.created_at.toISOString(),
      expires_at: s.expires_at?.toISOString() ?? null,
      revoked_at: s.revoked_at?.toISOString() ?? null,
      last_used_at: s.last_used_at?.toISOString() ?? null,
    })),
  });
});

// ---------------------------------------------------------------------------
// Rotate secret (step 17, DESIGN.md §8.3).
//
//   POST /v1/integrations/:id/rotate-secret   { "grace_period_seconds": 3600 }
//
//   1. id + body shape            404 / 400
//   2. policy: rotate in EVERY    404 (no shared team) / 403 + denied audit
//      granted team
//   3. ONE transaction:
//      lock the integration row (FOR UPDATE: concurrent rotations take turns)
//      still active?              409 integration_revoked
//      grace secret -> expired, current -> grace (or expired if grace = 0)
//      insert the new secret
//      grace = 0: tokens_valid_after = now() (tokens already issued stop working, §8.4)
//      audit row
//   -> 200 with the NEW secret, shown once
//
// With grace > 0 the partner deploys the new secret while the old one still
// works, and can watch the old one's last_used_at (detail endpoint) drop off.
// ---------------------------------------------------------------------------
integrationsRouter.post('/integrations/:id/rotate-secret', async (req, res) => {
  const user = currentUser(req);
  const notFound = new HttpProblem(404, 'integration_not_found', 'Integration not found');

  // 1.
  const id = req.params.id;
  const row = isUuid(id) ? await findIntegration(id.toLowerCase()) : undefined;
  if (!row) throw notFound;
  const { grace_period_seconds: grace } = parseBody(RotateSecretBody, req.body ?? {});
  const teamIds = row.grants.map((g) => g.team_id);

  // 2.
  const access = checkRotatePolicy(await listMemberships(user.id), teamIds);
  if (access.result === 'not_found') throw notFound;
  if (access.result === 'denied') {
    await writeDeniedAudit({
      actorType: 'user',
      actorId: user.id,
      action: 'integration.secret_rotated',
      integrationId: row.id,
      teamIds,
      metadata: { reason: 'insufficient_team_permission', team_id: access.teamId, permission: 'integrations:rotate' },
    });
    throw new HttpProblem(403, 'insufficient_team_permission', `You need integrations:rotate in team ${access.teamId}`, {
      team_id: access.teamId,
      permission: 'integrations:rotate',
    });
  }

  // 3.
  const clientSecret = generateClientSecret();
  const result = await withTransaction(async (client) => {
    const locked = await lockIntegration(client, row.id);
    if (locked?.status !== 'active') {
      throw new HttpProblem(409, 'integration_revoked', 'A revoked integration cannot get a new secret');
    }
    const out = await rotateOutSecrets(client, row.id, grace);
    await insertSecret(client, {
      integrationId: row.id,
      secretHash: hashSecret(clientSecret),
      secretHint: secretHint(clientSecret),
      createdBy: user.id,
    });
    const tokensValidAfter = grace === 0 ? await setTokensValidAfter(client, row.id) : null;
    await writeAudit(client, {
      actorType: 'user',
      actorId: user.id,
      action: 'integration.secret_rotated',
      integrationId: row.id,
      teamIds,
      metadata: {
        grace_period_seconds: grace,
        new_secret_hint: secretHint(clientSecret),
        previous_secret_hint: out.previous?.hint ?? null,
        previous_secret_expires_at: out.previous?.expires_at ?? null,
        expired_grace_secret_hints: out.expiredGraceHints,
        tokens_valid_after: tokensValidAfter,
      },
    });
    return { ...out, tokensValidAfter };
  });

  res.json({
    id: row.id,
    client_id: row.client_id,
    client_secret: clientSecret, // shown ONCE, like on create
    grace_period_seconds: grace,
    previous_secret: result.previous
      ? { hint: result.previous.hint, expires_at: result.previous.expires_at.toISOString() }
      : null,
    tokens_valid_after: result.tokensValidAfter?.toISOString() ?? null,
  });
});

// ---------------------------------------------------------------------------
// Revoke (step 18, DESIGN.md §8.4): the kill switch. Idempotent and terminal.
//
//   POST /v1/integrations/:id/revoke   { "reason": "leaked in a log" }   (reason optional)
//
//   1. id + body shape             404 / 400
//   2. policy: revoke in ANY       404 (no shared team) / 403 + denied audit
//      granted team
//   3. ONE transaction:
//      lock the integration row    (a concurrent rotate or revoke waits; a rotate
//                                   that runs after this gets 409)
//      already revoked?            -> nothing to do: same 200 as the first time
//      status = revoked, revoked_at/by/reason, tokens_valid_after = now()
//      valid secrets -> revoked    (POST /oauth/token: invalid_client from now on)
//      audit row
//   -> 200 with the integration as the detail endpoint shows it
//
// Tokens issued before this keep working on order-service until it learns
// about the revocation (step 19: within ~10 s) or they expire (5 min).
// ---------------------------------------------------------------------------
integrationsRouter.post('/integrations/:id/revoke', async (req, res) => {
  const user = currentUser(req);
  const notFound = new HttpProblem(404, 'integration_not_found', 'Integration not found');

  // 1.
  const id = req.params.id;
  const row = isUuid(id) ? await findIntegration(id.toLowerCase()) : undefined;
  if (!row) throw notFound;
  const { reason } = parseBody(RevokeBody, req.body ?? {});
  const teamIds = row.grants.map((g) => g.team_id);

  // 2.
  const access = checkRevokePolicy(await listMemberships(user.id), teamIds);
  if (access === 'not_found') throw notFound;
  if (access === 'denied') {
    await writeDeniedAudit({
      actorType: 'user',
      actorId: user.id,
      action: 'integration.revoked',
      integrationId: row.id,
      teamIds,
      metadata: { reason: 'insufficient_team_permission', permission: 'integrations:revoke' },
    });
    throw new HttpProblem(403, 'insufficient_team_permission', 'You need integrations:revoke in one of its teams', {
      permission: 'integrations:revoke',
    });
  }

  // 3.
  const tokensValidAfter = await withTransaction(async (client) => {
    const locked = await lockIntegration(client, row.id);
    if (locked?.status === 'revoked') return locked.tokens_valid_after; // already done: no change, no audit row

    const revoked = await markRevoked(client, { integrationId: row.id, revokedBy: user.id, reason });
    const secretHints = await revokeValidSecrets(client, row.id);
    await writeAudit(client, {
      actorType: 'user',
      actorId: user.id,
      action: 'integration.revoked',
      integrationId: row.id,
      teamIds,
      metadata: { reason, revoked_secret_hints: secretHints, tokens_valid_after: revoked.tokens_valid_after },
    });
    return revoked.tokens_valid_after;
  });

  // Read it back after COMMIT, so a repeated call returns exactly the same body.
  const after = (await findIntegration(row.id))!;
  res.json({ ...toSummary(after), tokens_valid_after: tokensValidAfter?.toISOString() ?? null });
});
