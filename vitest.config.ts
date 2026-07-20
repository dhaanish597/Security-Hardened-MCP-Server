import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
    coverage: {
      provider: 'v8',
      reportsDirectory: './coverage',
      include: ['src/**/*.ts'],
      // CLAUDE.md §8: 80% floor. src/tools/lib/ is first populated in M1 and is enforced now.
      // src/security/ gains its floor in M2, when auth code + tests exercise its helpers.
      thresholds: {
        'src/tools/lib/**/*.ts': { statements: 80, branches: 80, functions: 80, lines: 80 },
      },
    },
  },
});
