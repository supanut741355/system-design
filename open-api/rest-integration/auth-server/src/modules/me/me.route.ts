// GET /v1/me: who am I, and what may I do in each of my teams?
// (Mounted under /v1, behind authenticateUser + CSRF in app.ts.)
//
// A UI uses this to decide which buttons to show. The SERVER still checks
// permissions again on every action: hiding a button is not security.
import { Router } from 'express';
import { pool } from '../../db.js';
import { listMemberships } from '../../lib/permissions.js';
import { HttpProblem } from '../../lib/problem.js';
import { currentUser } from '../../middleware/authenticate-user.js';

export const meRouter = Router();

meRouter.get('/me', async (req, res) => {
  const session = currentUser(req);

  const { rows } = await pool.query<{ id: string; email: string; name: string }>(
    'SELECT id, email, name FROM users WHERE id = $1',
    [session.id],
  );
  const user = rows[0];
  // A validly signed token for a user that no longer exists: treat as logged out.
  if (!user) throw new HttpProblem(401, 'session_invalid', 'The session cookie is not valid, please log in again');

  const memberships = await listMemberships(user.id);

  res.json({
    user,
    session_expires_at: session.expiresAt.toISOString(),
    teams: memberships.map((m) => ({
      id: m.teamId,
      name: m.teamName,
      role: m.role,
      is_primary_owner: m.isPrimaryOwner,
      permissions: m.permissions,
    })),
  });
});
