// Reads and validates configuration ONCE at startup (same pattern as auth-server).
// A bad or missing value stops the process right away with a clear message.
import { z } from 'zod';

try {
  process.loadEnvFile(); // Node's built-in .env loader; real env vars win
} catch (err) {
  if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err; // no .env file is fine
}

const plainUrl = z
  .url({ protocol: /^https?$/ })
  .refine((u) => !u.endsWith('/') && !u.includes('?') && !u.includes('#'), {
    message: 'must be a plain URL without a trailing slash, query or fragment',
  });

const EnvSchema = z.object({
  PORT: z.coerce.number().int().min(1).max(65535).default(3002),
  DATABASE_URL: z.url({ protocol: /^postgres(ql)?$/ }),
  // The ONE issuer we trust. Compared exactly with the token's "iss".
  ISSUER: plainUrl.default('http://localhost:3001'),
  // Could also be discovered from ISSUER/.well-known/oauth-authorization-server
  // (its jwks_uri); configured directly to keep startup simple.
  JWKS_URL: z.url({ protocol: /^https?$/ }).optional(),
  JWKS_CACHE_MAX_AGE_SECONDS: z.coerce.number().int().min(1).max(86_400).default(300),
});

const parsed = EnvSchema.safeParse(process.env);
if (!parsed.success) {
  console.error(`Invalid configuration:\n${z.prettifyError(parsed.error)}`);
  process.exit(1);
}

export const config = Object.freeze({
  port: parsed.data.PORT,
  databaseUrl: parsed.data.DATABASE_URL,
  issuer: parsed.data.ISSUER,
  jwksUrl: parsed.data.JWKS_URL ?? `${parsed.data.ISSUER}/.well-known/jwks.json`,
  jwksCacheMaxAgeMs: parsed.data.JWKS_CACHE_MAX_AGE_SECONDS * 1000,
});
