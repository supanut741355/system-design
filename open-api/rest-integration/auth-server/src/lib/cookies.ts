// The two session cookies, their names and attributes, in ONE place
// (DESIGN.md §6.4). Clearing a cookie only works with the same name, Path
// and flags it was set with, so set and clear share the same options here.
//
//   access_token  the user JWT     HttpOnly  -> page JavaScript (and XSS) can't read it
//   csrf_token    random value     readable  -> the UI copies it into X-CSRF-Token (step 8)
import type { CookieOptions, Response } from 'express';
import { config } from '../config.js';

// With Secure cookies we add the __Host- prefix. The browser then accepts the
// cookie only if it is Secure, has Path=/ and NO Domain attribute, so a
// subdomain can't plant or overwrite it. (Needs HTTPS, so not on localhost.)
const prefix = config.cookieSecure ? '__Host-' : '';
export const ACCESS_COOKIE = `${prefix}access_token`;
export const CSRF_COOKIE = `${prefix}csrf_token`;

const base: CookieOptions = {
  secure: config.cookieSecure,
  sameSite: 'strict', // never sent on requests started by another site
  path: '/',
  // no `domain`: host-only cookie
};

export function setSessionCookies(res: Response, accessToken: string, csrfToken: string, maxAgeMs: number) {
  res.cookie(ACCESS_COOKIE, accessToken, { ...base, httpOnly: true, maxAge: maxAgeMs });
  res.cookie(CSRF_COOKIE, csrfToken, { ...base, httpOnly: false, maxAge: maxAgeMs });
}

export function clearSessionCookies(res: Response) {
  res.clearCookie(ACCESS_COOKIE, { ...base, httpOnly: true });
  res.clearCookie(CSRF_COOKIE, { ...base, httpOnly: false });
}
