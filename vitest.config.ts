import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
    coverage: {
      provider: 'v8',
      reportsDirectory: './coverage',
      include: ['src/**/*.ts'],
      // CLAUDE.md §8 mandates an 80% floor on src/security/ and src/tools/lib/.
      // Those dirs are empty in M0; thresholds are enabled as they fill in M2–M4.
    },
  },
});
