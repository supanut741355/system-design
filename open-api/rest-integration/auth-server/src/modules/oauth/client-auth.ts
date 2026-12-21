// Client authentication for POST /oauth/token (DESIGN.md §6.2, RFC 6749 §2.3.1).
//
// Two ways to send the credentials (exactly one per request):
//   client_secret_basic  Authorization: Basic base64(client_id ":" client_secret)   (preferred)
//   client_secret_post   client_id=...&client_secret=... in the form body
//
// Every failure (no such client, revoked, wrong secret, expired secret,
// malformed id) becomes the SAME 401 invalid_client, after the SAME work.
import { randomBytes } from 'node:crypto';
import type { Request } from 'express';
import { CLIENT_ID_PATTERN, findMatchingSecret, hashSecret } from '../../lib/secrets.js';
import { findActiveClient } from './oauth.repo.js';
import { invalidClient, OAuthError } from './oauth-error.js';

export interface PresentedCredentials {
  clientId: string;
  clientSecret: string;
  method: 'client_secret_basic' | 'client_secret_post';
}

/**
 * Parses the credentials. No credentials or a broken Basic header -> invalid_client.
 * Both methods at once -> invalid_request (RFC 6749 §2.3: use only one).
 */
export function readClientCredentials(req: Request): PresentedCredentials {
  const header = req.get('authorization');
  const body = (req.body ?? {}) as Record<string, unknown>;
  const inBody = body.client_id !== undefined || body.client_secret !== undefined;

  if (header !== undefined && inBody) {
    throw new OAuthError(400, 'invalid_request', 'Use one client authentication method, not both');
  }
  if (header !== undefined) {
    const basic = parseBasicAuth(header);
    if (!basic) throw invalidClient();
    return { ...basic, method: 'client_secret_basic' };
  }
  if (typeof body.client_id === 'string' && typeof body.client_secret === 'string') {
    return { clientId: body.client_id, clientSecret: body.client_secret, method: 'client_secret_post' };
  }
  throw invalidClient();
}

/**
 * "Basic " + base64(id ":" secret). RFC 6749 §2.3.1 form-urlencodes the id and
 * secret BEFORE base64, so decode that too. (Ours are base62 + "_", so it
 * changes nothing, but a standard client library may encode anyway.)
 */
export function parseBasicAuth(header: string): { clientId: string; clientSecret: string } | undefined {
  const match = /^Basic ([A-Za-z0-9+/]+=*)$/i.exec(header.trim());
  if (!match) return undefined;
  const decoded = Buffer.from(match[1]!, 'base64').toString('utf8');
  const colon = decoded.indexOf(':');
  if (colon < 1) return undefined; // no colon, or an empty client_id
  try {
    const formDecode = (s: string) => decodeURIComponent(s.replace(/\+/g, ' '));
    return { clientId: formDecode(decoded.slice(0, colon)), clientSecret: formDecode(decoded.slice(colon + 1)) };
  } catch {
    return undefined; // malformed %-encoding
  }
}

// Compared against when there are fewer than 2 real secrets. Random per
// process, so no input can ever match them.
const DUMMY_HASHES = [hashSecret(randomBytes(32).toString('hex')), hashSecret(randomBytes(32).toString('hex'))];
const CANDIDATES = 2; // an integration has at most 2 valid secrets (current + grace)

export interface AuthenticatedClient {
  integrationId: string;
  clientId: string;
  secretId: string; // which secret matched (for last_used_at)
  tokensValidAfter: Date | null;
}

/** Returns the client, or undefined. Always one lookup + exactly 2 compares. */
export async function authenticateClient(creds: PresentedCredentials): Promise<AuthenticatedClient | undefined> {
  // A malformed client_id can't exist: skip the query (its format is public anyway).
  const client = CLIENT_ID_PATTERN.test(creds.clientId) ? await findActiveClient(creds.clientId) : undefined;

  const real = client?.secrets ?? [];
  const padded = [
    ...real,
    ...DUMMY_HASHES.slice(0, CANDIDATES - real.length).map((secretHash) => ({ id: '', secretHash })),
  ];
  const match = findMatchingSecret(creds.clientSecret, padded);

  if (!client || !match || match.id === '') return undefined;
  return { integrationId: client.integrationId, clientId: client.clientId, secretId: match.id, tokensValidAfter: client.tokensValidAfter };
}
