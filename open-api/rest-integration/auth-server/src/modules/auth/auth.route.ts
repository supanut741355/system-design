// POST /auth/login   email + password -> session cookies
// POST /auth/logout  clear the session cookies
//
// Both sit behind CORS + the Origin check (app.ts). Login has no session yet,
// so the Origin check is its CSRF defence (it blocks "login CSRF": logging the
// victim into the attacker's account). Logout also needs X-CSRF-Token.
import { Router } from 'express';
import { z } from 'zod';
import { pool } from '../../db.js';
import { clearSessionCookies, setSessionCookies } from '../../lib/cookies.js';
import { DUMMY_PASSWORD_HASH, verifyPassword } from '../../lib/passwords.js';
import { HttpProblem } from '../../lib/problem.js';
import { parseBody } from '../../lib/validate.js';
import { authenticateUser } from '../../middleware/authenticate-user.js';
import { assertCsrfToken } from '../../middleware/csrf.js';
import { issueUserToken, USER_TOKEN_TTL_SECONDS } from './user-token.js';

export const authRouter = Router();

const LoginBody = z.object({
  email: z.email().max(254),
  password: z.string().min(1).max(200),
});

interface UserRow {
  id: string;
  email: string;
  name: string;
  password_hash: string;
}

authRouter.post('/auth/login', async (req, res) => {
  const { email, password } = parseBody(LoginBody, req.body);

  // email is citext, so ALICE@example.com finds alice@example.com
  const { rows } = await pool.query<UserRow>(
    'SELECT id, email, name, password_hash FROM users WHERE email = $1',
    [email],
  );
  const user = rows[0];

  // ALWAYS run scrypt, against a dummy hash when the email is unknown.
  // Same work, same timing, same error: the response doesn't reveal whether
  // the email has an account.
  const passwordOk = await verifyPassword(password, user?.password_hash ?? DUMMY_PASSWORD_HASH);
  if (!user || !passwordOk) {
    throw new HttpProblem(401, 'invalid_credentials', 'Email or password is incorrect');
  }

  const { token, csrfToken, expiresAt } = await issueUserToken(user.id);
  setSessionCookies(res, token, csrfToken, USER_TOKEN_TTL_SECONDS * 1000);

  res.set('Cache-Control', 'no-store'); // never cache a response that starts a session
  res.json({
    user: { id: user.id, email: user.email, name: user.name },
    csrf_token: csrfToken, // handy for curl scripts; the browser UI can read the cookie instead
    expires_at: expiresAt.toISOString(),
    // NOTE: the JWT itself is deliberately NOT in the body. It only exists in the HttpOnly cookie.
  });
});

authRouter.post('/auth/logout', authenticateUser({ optional: true }), (req, res) => {
  // A live session -> require the CSRF token, so another site can't log the
  // user out. No live session (missing, expired or invalid cookie) -> nothing
  // to protect: just clear the cookies, so the user can never get stuck.
  if (req.user) assertCsrfToken(req);

  // The JWT is stateless: a copy taken earlier stays valid until exp (<= 15 min).
  // Clearing the cookies ends the session in THIS browser. (DESIGN.md §6.4)
  clearSessionCookies(res);
  res.status(204).end();
});
