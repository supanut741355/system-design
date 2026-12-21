// GET /internal/v1/revocations: the revocation feed (DESIGN.md §7.3, §8.4).
//
// Tokens are stateless: order-service checks the signature and the claims and
// never asks auth-server about a token. So how does it learn that ERP Sync was
// revoked, or that its secret leaked (rotate with grace 0)? It polls this feed
// every 10 s and refuses any token with  iat <= tokens_valid_after.
//
//   X-Internal-Key: <shared secret>
//   -> 200 { "window_seconds": 360,
//            "revocations": [ { "integration_id": "…", "tokens_valid_after": "…" } ] }
//
// Only RECENT entries: a token lives 5 minutes, so once tokens_valid_after is
// older than that, every token it was meant to stop has expired anyway. The
// window adds a minute for clock skew (order-service accepts exp up to 5 s
// late) and for the poll delay. So the list stays small however many
// integrations were ever revoked, and order-service can simply replace its
// copy with each answer: no pruning logic on its side.
import { Router } from 'express';
import { config } from '../../config.js';
import { pool } from '../../db.js';
import { requireInternalKey } from '../../lib/internal-key.js';
import { INTEGRATION_TOKEN_TTL_SECONDS } from '../oauth/integration-token.js';

export const REVOCATION_WINDOW_SECONDS = INTEGRATION_TOKEN_TTL_SECONDS + 60;

export const internalRouter = Router();

internalRouter.get('/internal/v1/revocations', requireInternalKey(config.internalApiKey), async (_req, res) => {
  const { rows } = await pool.query<{ integration_id: string; tokens_valid_after: Date }>(
    `SELECT id AS integration_id, tokens_valid_after
     FROM integrations
     WHERE tokens_valid_after > now() - make_interval(secs => $1)
     ORDER BY tokens_valid_after`,
    [REVOCATION_WINDOW_SECONDS],
  );
  res.set('Cache-Control', 'no-store');
  res.json({ window_seconds: REVOCATION_WINDOW_SECONDS, revocations: rows });
});
