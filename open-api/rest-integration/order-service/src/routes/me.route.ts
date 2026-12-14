// GET /v1/me: "what does order-service see in my token?"
// A debugging aid for partner developers (like auth-server's /v1/me for users):
// which integration this is, and what it may do in which team.
import { Router } from 'express';
import { currentIntegration } from '../auth/authenticate.js';

export const meRouter = Router();

meRouter.get('/me', (req, res) => {
  const me = currentIntegration(req);
  res.json({
    integration_id: me.id,
    client_id: me.clientId,
    teams: me.teams,
    token: { id: me.tokenId, issued_at: new Date(me.issuedAt * 1000), expires_at: me.expiresAt },
  });
});
