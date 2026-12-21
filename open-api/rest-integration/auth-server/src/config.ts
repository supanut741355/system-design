// Reads and validates configuration ONCE at startup.
// A bad or missing value stops the process right away with a clear message,
// instead of failing later on the first request that needs it.
import { z } from 'zod';

// Load .env with Node's built-in loader (no dotenv package needed).
// Variables already set in the real environment win over the file.
try {
  process.loadEnvFile();
} catch (err) {
  if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err; // no .env file is fine
}

const EnvSchema = z.object({
  PORT: z.coerce.number().int().min(1).max(65535).default(3001),
  DATABASE_URL: z.url({ protocol: /^postgres(ql)?$/ }),
  // Who signs the tokens. Goes into every JWT as "iss"; verifiers check it.
  // RFC 8414: a URL with no query or fragment. No trailing slash, so it compares exactly.
  ISSUER: z
    .url({ protocol: /^https?$/ })
    .refine((u) => !u.endsWith('/') && !u.includes('?') && !u.includes('#'), {
      message: 'must be a plain URL without a trailing slash, query or fragment',
    })
    .default('http://localhost:3001'),
  // true in production (HTTPS). false on http://localhost. "true"/"false"/"1"/"0" accepted.
  COOKIE_SECURE: z.stringbool().default(false),
  // Browser origins allowed to call the management API (CORS + Origin check).
  // Comma-separated, each exactly scheme://host[:port], e.g. "http://localhost:5173".
  // POST /oauth/token: requests per minute per IP, and successful logins per
  // minute per client_id (in memory, per process). DESIGN.md §6.2.
  TOKEN_RATE_LIMIT_PER_MINUTE: z.coerce.number().int().min(1).max(100_000).default(10),
  // Shared secret that order-service sends as X-Internal-Key to read the
  // revocation feed (DESIGN.md §7.3). Same value in both services' .env.
  // No default: a missing key must stop startup, not leave the feed open.
  INTERNAL_API_KEY: z.string().min(32, 'must be at least 32 characters (try: openssl rand -base64 32)'),
  ALLOWED_ORIGINS: z
    .string()
    .default('http://localhost:5173')
    .transform((s) => s.split(',').map((o) => o.trim()).filter(Boolean))
    .pipe(
      z.array(
        z.string().refine(isOrigin, { message: 'each entry must be an origin like http://host:port (no path, no trailing slash)' }),
      ),
    ),
});

function isOrigin(value: string): boolean {
  try {
    return new URL(value).origin === value;
  } catch {
    return false;
  }
}

const parsed = EnvSchema.safeParse(process.env);
if (!parsed.success) {
  console.error(`Invalid configuration:\n${z.prettifyError(parsed.error)}`);
  process.exit(1);
}

export const config = Object.freeze({
  port: parsed.data.PORT,
  databaseUrl: parsed.data.DATABASE_URL,
  issuer: parsed.data.ISSUER,
  cookieSecure: parsed.data.COOKIE_SECURE,
  allowedOrigins: parsed.data.ALLOWED_ORIGINS,
  tokenRateLimitPerMinute: parsed.data.TOKEN_RATE_LIMIT_PER_MINUTE,
  internalApiKey: parsed.data.INTERNAL_API_KEY,
});
