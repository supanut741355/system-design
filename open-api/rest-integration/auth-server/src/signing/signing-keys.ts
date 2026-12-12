// The RS256 key pair that auth-server signs every JWT with.
//
//   PRIVATE key: never leaves auth-server. Signs tokens.
//                (POC: stored in auth_db.signing_keys. Production: a KMS / HSM.)
//   PUBLIC key:  published at /.well-known/jwks.json. Anyone can verify our
//                tokens with it, without calling auth-server on every request.
//   kid:         "key id". Every JWT header carries it, so a verifier knows WHICH
//                published key to check against. That is what makes key rotation
//                possible later: several keys can be published at the same time.
import {
  calculateJwkThumbprint,
  createLocalJWKSet,
  exportJWK,
  exportPKCS8,
  generateKeyPair,
  importPKCS8,
  type JWK,
} from 'jose';
import { pool } from '../db.js';

const ALG = 'RS256';

type PrivateKey = Awaited<ReturnType<typeof importPKCS8>>;
type VerificationKeys = ReturnType<typeof createLocalJWKSet>;

export interface SigningKey {
  kid: string;
  privateKey: PrivateKey;
}

// Loaded once at startup, then kept in memory.
let active: SigningKey | undefined;
let verificationKeys: VerificationKeys | undefined;

/**
 * Startup: load the active signing key, creating one first if there is none.
 * Returns created=false when the key already existed (or another instance made it).
 */
export async function loadSigningKey(): Promise<{ kid: string; created: boolean }> {
  let created = false;
  let row = await selectActiveKey();
  if (!row) {
    created = await insertNewKey();
    row = await selectActiveKey();
  }
  if (!row) throw new Error('no active signing key, even after creating one');

  // importPKCS8 makes a NON-extractable key: code that gets hold of it can
  // sign with it, but cannot export the private key material.
  active = { kid: row.kid, privateKey: await importPKCS8(row.private_key_pem, ALG) };

  // auth-server verifies its OWN user tokens (step 8) with the same public keys
  // it publishes, held in memory: no DB query per request. Like any verifier, it
  // picks the key by the token's kid.
  verificationKeys = createLocalJWKSet(await getPublicJwks());

  return { kid: row.kid, created };
}

/** The key to sign new tokens with (used from step 7 on). */
export function getSigningKey(): SigningKey {
  if (!active) throw new Error('loadSigningKey() has not run yet');
  return active;
}

/** Public keys to verify tokens auth-server signed itself (user tokens). */
export function getVerificationKeys(): VerificationKeys {
  if (!verificationKeys) throw new Error('loadSigningKey() has not run yet');
  return verificationKeys;
}

/** Public keys only, as a JWK Set. Includes 'retiring' keys so tokens they signed still verify. */
export async function getPublicJwks(): Promise<{ keys: JWK[] }> {
  const { rows } = await pool.query<{ public_jwk: JWK }>(
    `SELECT public_jwk FROM signing_keys
     WHERE status IN ('active', 'retiring')
     ORDER BY created_at DESC`,
  );
  return { keys: rows.map((r) => r.public_jwk) };
}

async function selectActiveKey() {
  const { rows } = await pool.query<{ kid: string; private_key_pem: string }>(
    `SELECT kid, private_key_pem FROM signing_keys WHERE status = 'active'`,
  );
  return rows[0];
}

async function insertNewKey(): Promise<boolean> {
  const { publicKey, privateKey } = await generateKeyPair(ALG, {
    modulusLength: 2048,
    extractable: true, // only so we can store it once, below
  });

  const jwk = await exportJWK(publicKey); // { kty: 'RSA', n, e }: public parts only
  // kid = RFC 7638 thumbprint: a SHA-256 hash of the public key itself, so the
  // same key always gets the same id and two different keys never share one.
  const kid = await calculateJwkThumbprint(jwk);
  const publicJwk: JWK = { ...jwk, kid, alg: ALG, use: 'sig' };

  // Two instances starting at the same moment could both reach this line.
  // The partial unique index "only one active key" lets exactly one INSERT
  // win; the other one does nothing, and both then load the winner's key.
  const result = await pool.query(
    `INSERT INTO signing_keys (kid, alg, public_jwk, private_key_pem, status)
     VALUES ($1, $2, $3, $4, 'active')
     ON CONFLICT (status) WHERE status = 'active' DO NOTHING`,
    [kid, ALG, publicJwk, await exportPKCS8(privateKey)],
  );
  return result.rowCount === 1;
}
