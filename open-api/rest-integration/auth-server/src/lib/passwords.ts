// Verifies a password against a stored scrypt hash.
//
// Stored format (see db/auth/02_seed.sql):  scrypt$N$r$p$<salt base64url>$<hash base64url>
// The cost parameters live INSIDE the stored value, so they can be raised later
// for new hashes while old hashes keep verifying with their own parameters.
//
// scrypt is deliberately slow (~50 ms) and memory-hungry: that is what makes
// guessing passwords from a stolen hash expensive. It is the right tool for
// LOW-entropy human passwords. (Client secrets in step 11 are 256 random bits
// and use plain SHA-256 instead.)
import { randomBytes, scrypt, timingSafeEqual, type ScryptOptions } from 'node:crypto';

const FORMAT = /^scrypt\$(\d+)\$(\d+)\$(\d+)\$([A-Za-z0-9_-]+)\$([A-Za-z0-9_-]+)$/;

// Used when the email doesn't exist, so the response takes as long as for a
// real user. Otherwise "unknown email" (fast) vs "wrong password" (slow)
// would tell an attacker which emails have accounts.
export const DUMMY_PASSWORD_HASH =
  `scrypt$16384$8$1$${randomBytes(16).toString('base64url')}$${randomBytes(64).toString('base64url')}`;

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const m = FORMAT.exec(stored);
  if (!m) throw new Error('unrecognised password hash format');
  const [, n, r, p, salt, hash] = m as unknown as [string, string, string, string, string, string];

  const N = Number(n);
  // Refuse absurd costs (a corrupted row must not be able to freeze the server).
  if (N > 2 ** 20) throw new Error('scrypt N too large');

  const expected = Buffer.from(hash, 'base64url');
  const actual = await scryptAsync(password, Buffer.from(salt, 'base64url'), expected.length, {
    N,
    r: Number(r),
    p: Number(p),
    maxmem: 256 * N * Number(r), // scrypt needs ~128*N*r bytes; leave headroom
  });
  // Constant-time compare: the time taken doesn't reveal how many bytes matched.
  return timingSafeEqual(actual, expected);
}

// crypto.scrypt runs on libuv's thread pool, so the event loop keeps serving
// other requests while a hash is computed (scryptSync would block them all).
function scryptAsync(password: string, salt: Buffer, keylen: number, options: ScryptOptions) {
  return new Promise<Buffer>((resolve, reject) => {
    scrypt(password, salt, keylen, options, (err, key) => (err ? reject(err) : resolve(key)));
  });
}
