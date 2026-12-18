import cloudflare from '@cloudflare/oxlint-config';
import { defineConfig } from 'oxlint';

export default defineConfig({
  extends: [cloudflare],
  env: cloudflare.env,
  ignorePatterns: [...cloudflare.ignorePatterns, 'circuits/build/**', 'dist/**'],
  rules: {
    // Kept off: every finding is AnonCreds protocol JSON (credentials, offers,
    // requests, presentations, credential definition values) or the JsonRecord
    // that request parsing starts from. The anoncreds library owns those
    // shapes, types them as JsonObject = Record<string, unknown> and validates
    // them in fromJson; modelling its wire formats here would duplicate that
    // and could drift from it. Fields this service reads are checked where
    // they are read (src/json.ts, src/controller/request-body.ts).
    'quality/no-unsafe-dictionary-type': 'off',
  },
  overrides: [
    {
      // The service has no logger: these console lines are its startup and
      // database-failure output in the container logs. Elsewhere, no-console
      // still applies.
      files: ['server.ts', 'src/db/pool.ts', 'src/db/migrate.ts'],
      rules: { 'no-console': 'off' },
    },
  ],
});
