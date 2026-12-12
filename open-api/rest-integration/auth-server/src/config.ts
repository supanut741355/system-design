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
});

const parsed = EnvSchema.safeParse(process.env);
if (!parsed.success) {
  console.error(`Invalid configuration:\n${z.prettifyError(parsed.error)}`);
  process.exit(1);
}

export const config = Object.freeze({
  port: parsed.data.PORT,
  databaseUrl: parsed.data.DATABASE_URL,
});
