// Integration credentials (DESIGN.md §6.1).
//
//   client_id      int_    + 22 base62 chars   ~131 bits   public, stored as plain text
//   client_secret  sk_int_ + 43 base62 chars   ~256 bits   shown ONCE, stored as SHA-256 hex + last-4 hint
//
// Why plain SHA-256 here when user passwords use slow scrypt (lib/passwords.ts)?
// A slow hash makes each GUESS expensive. That matters for human passwords,
// where an attacker with a stolen hash can try the few billion likely ones.
// A 256-bit random secret has no "likely" values: even at a trillion SHA-256
// guesses per second, finding it would take ~10^57 years. Slowness would add
// nothing but latency to every POST /oauth/token.
//
// The prefixes make leaked secrets easy to find: GitHub secret scanning,
// grep, log scrubbers. An `sk_int_` string in a log or a repo is an incident.
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

const BASE62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';

export const CLIENT_ID_PATTERN = /^int_[0-9A-Za-z]{22}$/; // same as the DB CHECK on integrations.client_id
export const CLIENT_SECRET_PATTERN = /^sk_int_[0-9A-Za-z]{43}$/;

export function generateClientId(): string {
  return `int_${randomBase62(22)}`;
}

export function generateClientSecret(): string {
  return `sk_int_${randomBase62(43)}`;
}

/** What gets stored: never the secret itself. 64 lowercase hex chars (DB CHECK). */
export function hashSecret(secret: string): string {
  return createHash('sha256').update(secret, 'utf8').digest('hex');
}

/** Last 4 chars, so a UI can show "sk_int_…AbCd" to tell secrets apart. */
export function secretHint(secret: string): string {
  return secret.slice(-4);
}

/** Does `presented` hash to `storedHashHex`? Constant-time compare. */
export function secretMatches(presented: string, storedHashHex: string): boolean {
  const actual = Buffer.from(hashSecret(presented), 'hex');
  const expected = Buffer.from(storedHashHex, 'hex');
  // Both are SHA-256 digests (32 bytes). The length check only guards a corrupt row.
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

/**
 * An integration has at most 2 valid secrets (current + one in its rotation
 * grace period). Checks EVERY candidate, with no early exit, so the time taken
 * doesn't reveal whether the first or second one matched. Returns the match.
 */
export function findMatchingSecret<T extends { secretHash: string }>(presented: string, candidates: T[]): T | undefined {
  let match: T | undefined;
  for (const candidate of candidates) {
    if (secretMatches(presented, candidate.secretHash) && match === undefined) match = candidate;
  }
  return match;
}

/**
 * `length` uniformly random base62 chars, using rejection sampling.
 *
 * The naive `byte % 62` is BIASED: 256 = 4*62 + 8, so the first 8 chars
 * ('0'-'7') would come up 5 times in 256 and the rest only 4. Instead, keep
 * only bytes < 248 (= 4*62), where every char has exactly 4 chances, and
 * throw away the 8 leftover values. About 3% of bytes are discarded.
 */
function randomBase62(length: number): string {
  let out = '';
  while (out.length < length) {
    for (const byte of randomBytes(length * 2)) {
      if (byte < 248) out += BASE62[byte % 62];
      if (out.length === length) break;
    }
  }
  return out;
}
